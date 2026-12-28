package main

// Workspace map: which repositories and top-level folders exist on which
// devices, and how the copies relate. Read-only on every device.

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	wsMapSchema       = "linuxmice.workspace.map.v1"
	wsReachTimeout    = 10 * time.Second
	wsLooseFilesLabel = "(files)"
	wsMaxMapDetail    = 160
)

// MapOptions configures `lmice workspace map`.
type MapOptions struct {
	Config  string
	Devices []string
	Roots   []string
}

// WorkspaceMap is the JSON output of `lmice workspace map`.
type WorkspaceMap struct {
	SchemaVersion         string            `json:"schema_version"`
	ObservedAtUnixSeconds uint64            `json:"observed_at_unix_seconds"`
	LocalDevice           string            `json:"local_device"`
	Roots                 []string          `json:"roots"`
	Devices               []MapDevice       `json:"devices"`
	Counts                MapCounts         `json:"counts"`
	Repositories          []RepositoryGroup `json:"repositories"`
	Folders               []FolderRow       `json:"folders"`
}

// MapCounts summarizes devices, repositories, folders, and verdict totals.
type MapCounts struct {
	Devices            uint64            `json:"devices"`
	DevicesCollected   uint64            `json:"devices_collected"`
	Repositories       uint64            `json:"repositories"`
	Folders            uint64            `json:"folders"`
	RepositoryVerdicts map[string]uint64 `json:"repository_verdicts"`
	FolderVerdicts     map[string]uint64 `json:"folder_verdicts"`
}

// MapDevice is one device's collection status in WorkspaceMap.
type MapDevice struct {
	Device       string   `json:"device"`
	Local        bool     `json:"local"`
	Status       string   `json:"status"`
	Detail       string   `json:"detail"`
	Collected    bool     `json:"collected"`
	Complete     bool     `json:"complete"`
	Repositories uint64   `json:"repositories"`
	Files        uint64   `json:"files"`
	Bytes        uint64   `json:"bytes"`
	Warnings     []string `json:"warnings"`
}

// RepositoryGroup is one repository row across devices in WorkspaceMap.
type RepositoryGroup struct {
	Key       string            `json:"key"`
	Name      string            `json:"name"`
	Identity  *string           `json:"identity"`
	Verdict   RepositoryVerdict `json:"verdict"`
	Checkouts []MapCheckout     `json:"checkouts"`
	MissingOn []string          `json:"missing_on"`
}

// MapCheckout is one device's checkout in a RepositoryGroup.
type MapCheckout struct {
	Device           string  `json:"device"`
	Path             string  `json:"path"`
	Remote           *string `json:"remote"`
	Branch           *string `json:"branch"`
	Head             *string `json:"head"`
	HeadShort        *string `json:"head_short"`
	DirtyEntries     uint64  `json:"dirty_entries"`
	UntrackedEntries uint64  `json:"untracked_entries"`
	StashEntries     uint64  `json:"stash_entries"`
	LocalOnlyCommits uint64  `json:"local_only_commits"`
	Upstream         *string `json:"upstream"`
	UpstreamAhead    uint64  `json:"upstream_ahead"`
	UpstreamBehind   uint64  `json:"upstream_behind"`
	Error            *string `json:"error"`
}

// RepositoryVerdict describes how checkouts in a group relate.
type RepositoryVerdict struct {
	Code     string   `json:"code"`
	Detail   string   `json:"detail"`
	Leading  []string `json:"leading"`
	Trailing []string `json:"trailing"`
	DirtyOn  []string `json:"dirty_on"`
}

// FolderRow is one top-level folder row across devices in WorkspaceMap.
type FolderRow struct {
	Root           string        `json:"root"`
	Name           string        `json:"name"`
	Path           string        `json:"path"`
	IsRepository   bool          `json:"is_repository"`
	Verdict        FolderVerdict `json:"verdict"`
	DifferingFiles uint64        `json:"differing_files"`
	Devices        []FolderSide  `json:"devices"`
}

// FolderVerdict describes how copies of a top-level folder relate.
type FolderVerdict struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// FolderSide is one device's stats for a top-level folder.
type FolderSide struct {
	Device                    string  `json:"device"`
	Present                   bool    `json:"present"`
	Files                     uint64  `json:"files"`
	Bytes                     uint64  `json:"bytes"`
	NewestModifiedUnixSeconds *uint64 `json:"newest_modified_unix_seconds"`
	Repositories              uint64  `json:"repositories"`
	OnlyHere                  uint64  `json:"only_here"`
	MissingHere               uint64  `json:"missing_here"`
	NewestHere                uint64  `json:"newest_here"`
}

type wsDeviceTarget struct {
	Device string
	Local  bool
}

type wsDeviceManifest struct {
	Status   MapDevice
	Manifest *WorkspaceManifest
}

type wsCommitPair struct {
	X, Y string
}

type wsCommitDiff struct {
	OnlyX, OnlyY uint64
}

type wsRelations map[wsCommitPair]wsCommitDiff

type wsCheckoutRef struct {
	Manifest   *WorkspaceManifest
	Repository *GitRepository
}

type wsGroupRefs struct {
	Key       string
	Identity  *string
	Name      string
	Checkouts []wsCheckoutRef
}

func wsWorkspaceMap(opts MapOptions) (WorkspaceMap, error) {
	roots, err := wsMapRoots(opts.Roots)
	if err != nil {
		return WorkspaceMap{}, err
	}
	devices, localDevice, err := wsResolveMapDevices(opts.Config, opts.Devices)
	if err != nil {
		return WorkspaceMap{}, err
	}
	collected := wsCollectDevices(opts.Config, devices, roots)
	var manifests []*WorkspaceManifest
	for i := range collected {
		if collected[i].Manifest != nil {
			manifests = append(manifests, collected[i].Manifest)
		}
	}
	groups := wsGroupRepositories(manifests)
	relations := wsProbeAncestry(opts.Config, collected, groups)
	collectedNames := make([]string, len(manifests))
	for i, m := range manifests {
		collectedNames[i] = m.Device
	}
	repositories := make([]RepositoryGroup, len(groups))
	for i, g := range groups {
		repositories[i] = wsBuildGroup(&g, relations[i], collectedNames)
	}
	folders := wsFolderRows(manifests)

	counts := MapCounts{
		Devices:            uint64(len(collected)),
		DevicesCollected:   uint64(len(manifests)),
		Repositories:       uint64(len(repositories)),
		Folders:            uint64(len(folders)),
		RepositoryVerdicts: map[string]uint64{},
		FolderVerdicts:     map[string]uint64{},
	}
	for _, g := range repositories {
		counts.RepositoryVerdicts[g.Verdict.Code]++
	}
	for _, f := range folders {
		counts.FolderVerdicts[f.Verdict.Code]++
	}
	deviceStatuses := make([]MapDevice, len(collected))
	for i, d := range collected {
		deviceStatuses[i] = d.Status
	}
	return WorkspaceMap{
		SchemaVersion:         wsMapSchema,
		ObservedAtUnixSeconds: wsObservedAtUnixSeconds(),
		LocalDevice:           localDevice,
		Roots:                 roots,
		Devices:               deviceStatuses,
		Counts:                counts,
		Repositories:          repositories,
		Folders:               folders,
	}, nil
}

func wsMapRoots(roots []string) ([]string, error) {
	if len(roots) == 0 {
		return slices.Clone(wsDefaultRoots), nil
	}
	home := os.Getenv("HOME")
	out := make([]string, 0, len(roots))
	for _, r := range roots {
		rel, ok := wsHomeRelative(r, home)
		if !ok {
			return nil, errors.New("map roots must be inside the home directory (~/...) so devices agree")
		}
		out = append(out, "~/"+rel)
	}
	return out, nil
}

func wsResolveMapDevices(config string, requested []string) ([]wsDeviceTarget, string, error) {
	var fleet []string
	if _, machines, err := loadMachinesFrom(config); err == nil {
		for _, m := range machines {
			if m.Kind == "device" {
				fleet = append(fleet, m.ID)
			}
		}
	}
	local := ""
	for _, d := range fleet {
		if ok, err := wsIsLocalDevice(config, d); err == nil && ok {
			local = d
			break
		}
	}
	if local == "" {
		local = wsLocalDeviceName()
	}
	var names []string
	if len(requested) == 0 {
		names = slices.Clone(fleet)
		if !slices.Contains(names, local) {
			names = append(names, local)
		}
	} else {
		names = slices.Clone(requested)
	}
	seen := map[string]bool{}
	var out []wsDeviceTarget
	for _, name := range names {
		if err := wsValidateDeviceName(name); err != nil {
			return nil, "", err
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		isLocal := name == local
		if !isLocal {
			var err error
			isLocal, err = wsIsLocalDevice(config, name)
			if err != nil {
				return nil, "", err
			}
		}
		out = append(out, wsDeviceTarget{Device: name, Local: isLocal})
	}
	return out, local, nil
}

func wsCollectDevices(config string, devices []wsDeviceTarget, roots []string) []wsDeviceManifest {
	results := make([]wsDeviceManifest, len(devices))
	var wg sync.WaitGroup
	for i, d := range devices {
		wg.Add(1)
		go func(idx int, dev wsDeviceTarget) {
			defer wg.Done()
			results[idx] = wsCollectDevice(config, dev.Device, dev.Local, roots)
		}(i, d)
	}
	wg.Wait()
	return results
}

func wsCollectDevice(config, device string, local bool, roots []string) wsDeviceManifest {
	failed := func(status, detail string) wsDeviceManifest {
		return wsDeviceManifest{
			Status: wsDeviceStatus(device, local, status, wsShortDetail(detail)),
		}
	}
	var m WorkspaceManifest
	var err error
	if local {
		m, err = wsCollectLocalManifest(wsLocalManifestOptions{
			Device: device,
			Roots:  roots,
			Fast:   true,
		})
		if err == nil {
			m.Device = device
		}
	} else if wsIsWindowsDevice(config, device) {
		return failed(
			"not for Windows",
			fmt.Sprintf("%s is a Windows PC, which the map does not read yet; its checkouts: lmice checkouts -d %s", device, device),
		)
	} else {
		reach, rerr := wsFleetExecBounded(config, device, []string{"true"}, "", 4096, wsReachTimeout)
		if rerr != nil {
			return failed("error", rerr.Error())
		}
		if !reach.success {
			reason := "SSH did not answer"
			lines := strings.Split(reach.stderr, "\n")
			for i := len(lines) - 1; i >= 0; i-- {
				if t := strings.TrimSpace(lines[i]); t != "" {
					reason = t
					break
				}
			}
			return failed("offline", reason)
		}
		m, err = wsLoadManifestForDevice(config, device, roots, true)
	}
	if err != nil {
		detail := err.Error()
		outdated := false
		for _, marker := range []string{
			"not installed",
			"unexpected argument",
			"unsupported continuity manifest schema",
			"parse continuity manifest",
		} {
			if strings.Contains(detail, marker) {
				outdated = true
				break
			}
		}
		status := "error"
		if outdated {
			status = "endpoint-outdated"
		}
		return failed(status, detail)
	}
	current := wsEndpointCapable(m.Capabilities)
	statusCode := "ok"
	detail := ""
	if !current {
		statusCode = "endpoint-outdated"
		detail = "endpoint lmice predates stash and local-only commit facts"
	}
	st := wsDeviceStatus(device, local, statusCode, detail)
	st.Collected = true
	st.Complete = m.Complete
	st.Repositories = uint64(len(m.Repositories))
	st.Files = m.FileCount
	st.Bytes = m.ByteCount
	st.Warnings = slices.Clone(m.Warnings)
	if st.Warnings == nil {
		st.Warnings = []string{}
	}
	return wsDeviceManifest{Status: st, Manifest: &m}
}

func wsDeviceStatus(device string, local bool, status, detail string) MapDevice {
	return MapDevice{
		Device:   device,
		Local:    local,
		Status:   status,
		Detail:   detail,
		Warnings: []string{},
	}
}

func wsShortDetail(detail string) string {
	line := ""
	for _, l := range strings.Split(detail, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			line = t
			break
		}
	}
	runes := []rune(line)
	if len(runes) > wsMaxMapDetail {
		return string(runes[:wsMaxMapDetail]) + "..."
	}
	return line
}

func wsGroupRepositories(manifests []*WorkspaceManifest) []wsGroupRefs {
	type rawGroup struct {
		identity  *string
		checkouts []wsCheckoutRef
	}
	groups := map[string]*rawGroup{}
	var unnamed []wsCheckoutRef
	for _, m := range manifests {
		for i := range m.Repositories {
			r := &m.Repositories[i]
			ref := wsCheckoutRef{Manifest: m, Repository: r}
			if r.Remote != nil {
				if id, ok := wsRemoteIdentity(*r.Remote); ok {
					key := "remote:" + id
					g := groups[key]
					if g == nil {
						idCopy := id
						g = &rawGroup{identity: &idCopy}
						groups[key] = g
					}
					g.checkouts = append(g.checkouts, ref)
					continue
				}
			}
			unnamed = append(unnamed, ref)
		}
	}
	for _, ref := range unnamed {
		p := wsHomeRelativeRepo(ref.Manifest, ref.Repository)
		var matches []string
		for key, g := range groups {
			if !strings.HasPrefix(key, "remote:") {
				continue
			}
			for _, other := range g.checkouts {
				if other.Manifest.Device != ref.Manifest.Device && wsHomeRelativeRepo(other.Manifest, other.Repository) == p {
					matches = append(matches, key)
					break
				}
			}
		}
		key := "path:" + p
		if len(matches) == 1 {
			key = matches[0]
		}
		g := groups[key]
		if g == nil {
			g = &rawGroup{}
			groups[key] = g
		}
		g.checkouts = append(g.checkouts, ref)
	}

	type sortItem struct {
		baseLower string
		path      string
		group     wsGroupRefs
	}
	var sorted []sortItem
	for _, key := range wsSortedMapKeys(groups) {
		g := groups[key]
		base := "~/" + strings.TrimPrefix(key, "path:")
		if g.identity != nil {
			base = *g.identity
		}
		seenDevs := map[string]bool{}
		crowded := false
		for _, c := range g.checkouts {
			if seenDevs[c.Manifest.Device] {
				crowded = true
				break
			}
			seenDevs[c.Manifest.Device] = true
		}
		if !crowded {
			sorted = append(sorted, sortItem{
				baseLower: strings.ToLower(base),
				group: wsGroupRefs{
					Key:       key,
					Identity:  g.identity,
					Name:      base,
					Checkouts: g.checkouts,
				},
			})
			continue
		}
		byPath := map[string]map[string]bool{}
		for _, c := range g.checkouts {
			p := wsHomeRelativeRepo(c.Manifest, c.Repository)
			if byPath[p] == nil {
				byPath[p] = map[string]bool{}
			}
			byPath[p][c.Manifest.Device] = true
		}
		primary := ""
		primaryCount := -1
		for _, p := range wsSortedMapKeys(byPath) {
			n := len(byPath[p])
			if n > primaryCount ||
				(n == primaryCount && len(p) < len(primary)) ||
				(n == primaryCount && len(p) == len(primary) && p < primary) {
				primary = p
				primaryCount = n
			}
		}
		devCount := map[string]int{}
		for _, c := range g.checkouts {
			devCount[c.Manifest.Device]++
		}
		rows := map[string][]wsCheckoutRef{}
		for _, c := range g.checkouts {
			p := wsHomeRelativeRepo(c.Manifest, c.Repository)
			rowKey := p
			if p == primary || devCount[c.Manifest.Device] == 1 {
				rowKey = ""
			}
			rows[rowKey] = append(rows[rowKey], c)
		}
		for _, p := range wsSortedMapKeys(rows) {
			rk, name := key, base
			if p != "" {
				rk = key + "@" + p
				name = "~/" + p
			}
			sorted = append(sorted, sortItem{
				baseLower: strings.ToLower(base),
				path:      p,
				group: wsGroupRefs{
					Key:       rk,
					Identity:  g.identity,
					Name:      name,
					Checkouts: rows[p],
				},
			})
		}
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].baseLower != sorted[j].baseLower {
			return sorted[i].baseLower < sorted[j].baseLower
		}
		return sorted[i].path < sorted[j].path
	})
	out := make([]wsGroupRefs, len(sorted))
	for i, s := range sorted {
		out[i] = s.group
	}
	return out
}

func wsCheckoutFacts(ref wsCheckoutRef) MapCheckout {
	r := ref.Repository
	var headShort *string
	if r.Head != nil {
		s := *r.Head
		if len(s) > 7 {
			s = s[:7]
		}
		headShort = &s
	}
	return MapCheckout{
		Device:           ref.Manifest.Device,
		Path:             "~/" + wsHomeRelativeRepo(ref.Manifest, r),
		Remote:           r.Remote,
		Branch:           r.Branch,
		Head:             r.Head,
		HeadShort:        headShort,
		DirtyEntries:     r.ChangedEntries,
		UntrackedEntries: r.UntrackedEntries,
		StashEntries:     r.StashEntries,
		LocalOnlyCommits: r.LocalOnlyCommits,
		Upstream:         r.Upstream,
		UpstreamAhead:    r.Ahead,
		UpstreamBehind:   r.Behind,
		Error:            r.Error,
	}
}

func wsBuildGroup(g *wsGroupRefs, relations wsRelations, collected []string) RepositoryGroup {
	checkouts := make([]MapCheckout, len(g.Checkouts))
	for i, ref := range g.Checkouts {
		checkouts[i] = wsCheckoutFacts(ref)
	}
	pos := func(dev string) int {
		idx := slices.Index(collected, dev)
		if idx < 0 {
			return len(collected)
		}
		return idx
	}
	sort.Slice(checkouts, func(i, j int) bool {
		pi, pj := pos(checkouts[i].Device), pos(checkouts[j].Device)
		if pi != pj {
			return pi < pj
		}
		return checkouts[i].Path < checkouts[j].Path
	})
	missingOn := []string{}
	for _, dev := range collected {
		found := false
		for _, c := range checkouts {
			if c.Device == dev {
				found = true
				break
			}
		}
		if !found {
			missingOn = append(missingOn, dev)
		}
	}
	return RepositoryGroup{
		Key:       g.Key,
		Name:      g.Name,
		Identity:  g.Identity,
		Verdict:   wsRepositoryVerdict(checkouts, relations, len(collected)),
		Checkouts: checkouts,
		MissingOn: missingOn,
	}
}

func wsRepositoryVerdict(checkouts []MapCheckout, relations wsRelations, collectedDevices int) RepositoryVerdict {
	devCount := map[string]int{}
	for _, c := range checkouts {
		devCount[c.Device]++
	}
	label := func(c *MapCheckout) string {
		if devCount[c.Device] > 1 {
			return c.Device + ":" + c.Path
		}
		return c.Device
	}
	dirtyOn := []string{}
	for i := range checkouts {
		if checkouts[i].DirtyEntries > 0 {
			dirtyOn = append(dirtyOn, label(&checkouts[i]))
		}
	}
	dirtyNote := ""
	if len(dirtyOn) > 0 {
		dirtyNote = "; uncommitted work on " + strings.Join(dirtyOn, ", ")
	}
	verdict := func(code, detail string) RepositoryVerdict {
		return RepositoryVerdict{
			Code:     code,
			Detail:   detail,
			Leading:  []string{},
			Trailing: []string{},
			DirtyOn:  dirtyOn,
		}
	}
	for i := range checkouts {
		if checkouts[i].Error != nil {
			return verdict("unknown", fmt.Sprintf("Git status failed on %s%s", label(&checkouts[i]), dirtyNote))
		}
	}
	if len(devCount) == 1 && collectedDevices > 1 {
		dev := checkouts[0].Device
		return verdict("only-on", fmt.Sprintf("only on %s%s", dev, dirtyNote))
	}
	for i := range checkouts {
		if checkouts[i].Head == nil {
			return verdict("unknown", fmt.Sprintf("no commits yet on %s%s", label(&checkouts[i]), dirtyNote))
		}
	}
	headSet := map[string]bool{}
	var stashes []string
	for i := range checkouts {
		if checkouts[i].Head != nil {
			headSet[*checkouts[i].Head] = true
		}
		if checkouts[i].StashEntries > 0 {
			stashes = append(stashes, fmt.Sprintf("%d on %s", checkouts[i].StashEntries, label(&checkouts[i])))
		}
	}
	stashNote := ""
	if len(stashes) > 0 {
		stashNote = "; stashes: " + strings.Join(stashes, ", ")
	}
	heads := wsSortedMapKeys(headSet)
	if len(heads) <= 1 {
		short := ""
		if len(heads) == 1 {
			short = heads[0][:min(7, len(heads[0]))]
		}
		if len(dirtyOn) == 0 {
			return verdict("same", fmt.Sprintf("all at %s%s", short, stashNote))
		}
		var entries []string
		for i := range checkouts {
			if checkouts[i].DirtyEntries > 0 {
				entries = append(entries, fmt.Sprintf("%s (%s)", label(&checkouts[i]), wsPlural(checkouts[i].DirtyEntries, "entry")))
			}
		}
		return verdict("dirty", fmt.Sprintf("same commit %s; uncommitted work on %s%s", short, strings.Join(entries, ", "), stashNote))
	}

	rel := func(x, y string) (uint64, uint64, bool) {
		if x < y {
			d, ok := relations[wsCommitPair{x, y}]
			return d.OnlyX, d.OnlyY, ok
		}
		d, ok := relations[wsCommitPair{y, x}]
		return d.OnlyY, d.OnlyX, ok
	}

	leadingHead := ""
	for _, cand := range heads {
		allBehind := true
		for _, h := range heads {
			if h == cand {
				continue
			}
			only, _, ok := rel(h, cand)
			if !ok || only != 0 {
				allBehind = false
				break
			}
		}
		if allBehind {
			leadingHead = cand
			break
		}
	}
	if leadingHead != "" {
		leading := []string{}
		type trailItem struct {
			name   string
			behind uint64
		}
		var trailing []trailItem
		for i := range checkouts {
			c := &checkouts[i]
			if c.Head != nil && *c.Head == leadingHead {
				leading = append(leading, label(c))
			} else {
				var behind uint64
				if c.Head != nil {
					if _, miss, ok := rel(*c.Head, leadingHead); ok {
						behind = miss
					}
				}
				trailing = append(trailing, trailItem{name: label(c), behind: behind})
			}
		}
		countSet := map[uint64]bool{}
		names := make([]string, len(trailing))
		for i, tr := range trailing {
			countSet[tr.behind] = true
			names[i] = tr.name
		}
		var by string
		if len(countSet) == 1 {
			by = "by " + wsPlural(trailing[0].behind, "commit")
		} else {
			parts := make([]string, len(trailing))
			for i, tr := range trailing {
				parts[i] = fmt.Sprintf("%d (%s)", tr.behind, tr.name)
			}
			by = "by " + strings.Join(parts, ", ")
		}
		return RepositoryVerdict{
			Code:     "behind",
			Detail:   fmt.Sprintf("%s behind %s %s%s%s", strings.Join(names, ", "), strings.Join(leading, ", "), by, dirtyNote, stashNote),
			Leading:  leading,
			Trailing: names,
			DirtyOn:  dirtyOn,
		}
	}

	for i, x := range heads {
		for _, y := range heads[i+1:] {
			onlyX, onlyY, ok := rel(x, y)
			if ok && onlyX > 0 && onlyY > 0 {
				at := func(head string) string {
					var labels []string
					for j := range checkouts {
						if checkouts[j].Head != nil && *checkouts[j].Head == head {
							labels = append(labels, label(&checkouts[j]))
						}
					}
					return strings.Join(labels, ", ")
				}
				return verdict("diverged", fmt.Sprintf("%s and %s diverged (%d and %d commits of their own)%s%s", at(x), at(y), onlyX, onlyY, dirtyNote, stashNote))
			}
		}
	}
	return verdict("unknown", fmt.Sprintf("different commits and no device holds both, so ancestry is unknown (fetch to compare)%s", dirtyNote))
}

type wsAncestryEntry struct {
	Group int
	Dir   string
	Heads []string
}

type wsGroupQuestion struct {
	Group    int
	Question wsRelateQuestion
}

func wsAncestryQuestions(entries []wsAncestryEntry) []wsGroupQuestion {
	var out []wsGroupQuestion
	for _, e := range entries {
		headSet := map[string]bool{}
		for _, h := range e.Heads {
			if wsAllASCIIHex(h) {
				headSet[h] = true
			}
		}
		heads := wsSortedMapKeys(headSet)
		for i, x := range heads {
			for _, y := range heads[i+1:] {
				out = append(out, wsGroupQuestion{
					Group:    e.Group,
					Question: wsRelateQuestion{Path: e.Dir, A: x, B: y},
				})
			}
		}
	}
	return out
}

func wsProbeAncestry(config string, collected []wsDeviceManifest, groups []wsGroupRefs) []wsRelations {
	relations := make([]wsRelations, len(groups))
	for i := range relations {
		relations[i] = wsRelations{}
	}
	wanted := map[string][]wsAncestryEntry{}
	for idx, g := range groups {
		headSet := map[string]bool{}
		for _, c := range g.Checkouts {
			if c.Repository.Head != nil {
				headSet[*c.Repository.Head] = true
			}
		}
		if len(headSet) < 2 {
			continue
		}
		heads := wsSortedMapKeys(headSet)
		for _, c := range g.Checkouts {
			if c.Repository.Error != nil {
				continue
			}
			wanted[c.Manifest.Device] = append(wanted[c.Manifest.Device], wsAncestryEntry{
				Group: idx,
				Dir:   wsRepoDirectory(c.Manifest, c.Repository),
				Heads: heads,
			})
		}
	}
	if len(wanted) == 0 {
		return relations
	}
	type probeResult struct {
		group int
		x, y  string
		ans   wsRelation
	}
	var mu sync.Mutex
	var results []probeResult
	var wg sync.WaitGroup
	for dev, entries := range wanted {
		local := false
		for _, d := range collected {
			if d.Status.Device == dev && d.Status.Local {
				local = true
				break
			}
		}
		wg.Add(1)
		go func(device string, isLocal bool, list []wsAncestryEntry) {
			defer wg.Done()
			gqs := wsAncestryQuestions(list)
			qs := make([]wsRelateQuestion, len(gqs))
			for i, gq := range gqs {
				qs[i] = gq.Question
			}
			answers, err := wsRelate(config, device, isLocal, qs, 0)
			if err != nil {
				return
			}
			mu.Lock()
			for i, gq := range gqs {
				if i < len(answers) {
					results = append(results, probeResult{
						group: gq.Group,
						x:     gq.Question.A,
						y:     gq.Question.B,
						ans:   answers[i],
					})
				}
			}
			mu.Unlock()
		}(dev, local, entries)
	}
	wg.Wait()
	for _, r := range results {
		if r.ans.holdsBoth() {
			relations[r.group][wsCommitPair{r.x, r.y}] = wsCommitDiff{OnlyX: r.ans.Ahead, OnlyY: r.ans.Behind}
		}
	}
	return relations
}

type wsFileStat struct {
	size     uint64
	modified uint64
}

type wsFolderFacts struct {
	present      bool
	isRepository bool
	repositories uint64
	files        map[string]wsFileStat
}

func wsFolderRows(manifests []*WorkspaceManifest) []FolderRow {
	checkouts := map[string]bool{}
	for _, m := range manifests {
		for i := range m.Repositories {
			checkouts[wsHomeRelativeRepo(m, &m.Repositories[i])] = true
		}
	}
	insideCheckout := func(homePath string) bool {
		prefix := ""
		for _, comp := range strings.Split(homePath, "/") {
			if prefix != "" {
				prefix += "/"
			}
			prefix += comp
			if checkouts[prefix] {
				return true
			}
		}
		return false
	}

	type folderKey struct{ root, name string }
	folders := map[folderKey][]wsFolderFacts{}
	slot := func(pos int, root, name string) *wsFolderFacts {
		k := folderKey{root, name}
		list := folders[k]
		if list == nil {
			list = make([]wsFolderFacts, len(manifests))
			for i := range list {
				list[i].files = map[string]wsFileStat{}
			}
			folders[k] = list
		}
		return &list[pos]
	}

	for pos, m := range manifests {
		roots := map[string]string{}
		for _, r := range m.Roots {
			roots[r.ID] = r.RelativeHome
		}
		for i := range m.Repositories {
			r := &m.Repositories[i]
			rootRel, ok := roots[r.RootID]
			if !ok {
				continue
			}
			name, _, _ := strings.Cut(r.Path, "/")
			if name == "" {
				continue
			}
			f := slot(pos, rootRel, name)
			f.present = true
			f.repositories++
			if r.Path == name {
				f.isRepository = true
			}
		}
		for i := range m.Entries {
			e := &m.Entries[i]
			rootRel, ok := roots[e.RootID]
			if !ok {
				continue
			}
			var name string
			var nested bool
			if head, _, hasSlash := strings.Cut(e.Path, "/"); hasSlash {
				name, nested = head, true
			} else if e.Kind == "directory" {
				name, nested = e.Path, false
			} else {
				name, nested = wsLooseFilesLabel, true
			}
			f := slot(pos, rootRel, name)
			f.present = true
			if !nested || e.Kind == "directory" || insideCheckout(rootRel+"/"+e.Path) {
				continue
			}
			var mod uint64
			if e.ModifiedAtUnixSeconds != nil {
				mod = *e.ModifiedAtUnixSeconds
			}
			f.files[e.Path] = wsFileStat{size: e.Size, modified: mod}
		}
	}

	keys := make([]folderKey, 0, len(folders))
	for k := range folders {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].root != keys[j].root {
			return keys[i].root < keys[j].root
		}
		return keys[i].name < keys[j].name
	})
	rows := make([]FolderRow, len(keys))
	for i, k := range keys {
		rows[i] = wsCompareFolderRow(manifests, k.root, k.name, folders[k])
	}
	return rows
}

func wsCompareFolderRow(manifests []*WorkspaceManifest, root, name string, facts []wsFolderFacts) FolderRow {
	sides := make([]FolderSide, len(manifests))
	var holders []int
	for i, m := range manifests {
		f := &facts[i]
		var totalBytes uint64
		var newest *uint64
		for _, st := range f.files {
			totalBytes += st.size
			if newest == nil || st.modified > *newest {
				v := st.modified
				newest = &v
			}
		}
		sides[i] = FolderSide{
			Device:                    m.Device,
			Present:                   f.present,
			Files:                     uint64(len(f.files)),
			Bytes:                     totalBytes,
			NewestModifiedUnixSeconds: newest,
			Repositories:              f.repositories,
		}
		if f.present {
			holders = append(holders, i)
		}
	}
	pathSet := map[string]bool{}
	for _, idx := range holders {
		for p := range facts[idx].files {
			pathSet[p] = true
		}
	}
	var differing, conflicting uint64
	for _, p := range wsSortedMapKeys(pathSet) {
		type copyItem struct {
			idx  int
			stat wsFileStat
		}
		var copies []copyItem
		for _, idx := range holders {
			if st, ok := facts[idx].files[p]; ok {
				copies = append(copies, copyItem{idx: idx, stat: st})
			} else {
				sides[idx].MissingHere++
			}
		}
		if len(copies) == 1 && len(holders) > 1 {
			sides[copies[0].idx].OnlyHere++
			continue
		}
		first := copies[0].stat
		identical := true
		for _, c := range copies[1:] {
			if c.stat.size != first.size || wsAbsDiffU64(c.stat.modified, first.modified) > wsMtimeToleranceSecond {
				identical = false
				break
			}
		}
		if identical {
			continue
		}
		differing++
		newestIdx := copies[0].idx
		newestMod := copies[0].stat.modified
		for _, c := range copies[1:] {
			if c.stat.modified > newestMod {
				newestIdx = c.idx
				newestMod = c.stat.modified
			}
		}
		strictlyNewest := true
		for _, c := range copies {
			if c.idx != newestIdx && newestMod <= c.stat.modified+wsMtimeToleranceSecond {
				strictlyNewest = false
				break
			}
		}
		if strictlyNewest {
			sides[newestIdx].NewestHere++
		} else {
			conflicting++
		}
	}

	label := fmt.Sprintf("~/%s/%s", root, name)
	isRepo := false
	for _, f := range facts {
		if f.isRepository {
			isRepo = true
			break
		}
	}
	namesOf := func(indices []int) string {
		ns := make([]string, len(indices))
		for i, idx := range indices {
			ns[i] = sides[idx].Device
		}
		return strings.Join(ns, ", ")
	}
	var absent []int
	for i := range sides {
		if !slices.Contains(holders, i) {
			absent = append(absent, i)
		}
	}
	var parts []string
	if len(absent) > 0 {
		parts = append(parts, "absent on "+namesOf(absent))
	}
	for _, s := range sides {
		if len(holders) == 2 && s.OnlyHere > 0 {
			parts = append(parts, fmt.Sprintf("%d only on %s", s.OnlyHere, s.Device))
		} else if len(holders) > 2 && s.MissingHere > 0 {
			parts = append(parts, fmt.Sprintf("%d missing on %s", s.MissingHere, s.Device))
		}
	}
	for _, s := range sides {
		if s.NewestHere > 0 {
			parts = append(parts, fmt.Sprintf("%d newer on %s", s.NewestHere, s.Device))
		}
	}
	if conflicting > 0 {
		parts = append(parts, fmt.Sprintf("%d differ at the same time", conflicting))
	}
	var verdict FolderVerdict
	switch {
	case isRepo:
		verdict = FolderVerdict{Code: "repository", Detail: "Git checkout; see repositories"}
	case len(holders) == 1 && len(sides) > 1:
		verdict = FolderVerdict{Code: "only-on", Detail: "only on " + namesOf(holders)}
	case len(parts) == 0:
		var count uint64
		if len(holders) > 0 {
			count = sides[holders[0]].Files
		}
		verdict = FolderVerdict{Code: "same", Detail: wsPlural(count, "file") + " identical"}
	default:
		verdict = FolderVerdict{Code: "differs", Detail: strings.Join(parts, ", ")}
	}
	return FolderRow{
		Root:           "~/" + root,
		Name:           name,
		Path:           label,
		IsRepository:   isRepo,
		Verdict:        verdict,
		DifferingFiles: differing,
		Devices:        sides,
	}
}

func wsAbsDiffU64(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return b - a
}

func wsPlural(count uint64, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	if stem, ok := strings.CutSuffix(noun, "y"); ok {
		return fmt.Sprintf("%d %sies", count, stem)
	}
	return fmt.Sprintf("%d %ss", count, noun)
}
