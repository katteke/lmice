package main

// Retirement readiness: can a device be switched off without losing work?
// Reports everything that exists only on DEVICE: uncommitted or stashed Git
// changes, local-only commits, ignored local state, and files missing or
// newer on DEVICE. Read-only on both devices.

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	wsRetireReportSchema   = "linuxmice.workspace.retire.v1"
	wsProbeOutputLimit     = 4 * 1024 * 1024
	wsProbeTimeout         = 120 * time.Second
	wsMtimeToleranceSecond = 2
	wsMaxListedPaths       = 40
)

var wsDefaultRoots = []string{"~/Documents", "~/Desktop"}

// RetireFinding is one blocker, warning, or info finding from workspace retire.
type RetireFinding struct {
	Severity   string  `json:"severity"`
	Code       string  `json:"code"`
	Location   string  `json:"location"`
	Detail     string  `json:"detail"`
	Suggestion *string `json:"suggestion"`
}

// RetireCounts summarizes what workspace retire checked and found.
type RetireCounts struct {
	RepositoriesChecked uint64 `json:"repositories_checked"`
	FilesChecked        uint64 `json:"files_checked"`
	Blockers            uint64 `json:"blockers"`
	Warnings            uint64 `json:"warnings"`
	FilesOnlyOnDevice   uint64 `json:"files_only_on_device"`
	BytesOnlyOnDevice   uint64 `json:"bytes_only_on_device"`
	FilesNewerOnDevice  uint64 `json:"files_newer_on_device"`
	FilesOlderOnDevice  uint64 `json:"files_older_on_device"`
}

// RetireReport is the JSON output of `lmice workspace retire`.
type RetireReport struct {
	SchemaVersion         string          `json:"schema_version"`
	Device                string          `json:"device"`
	Successor             string          `json:"successor"`
	ObservedAtUnixSeconds uint64          `json:"observed_at_unix_seconds"`
	Ready                 bool            `json:"ready"`
	Roots                 []string        `json:"roots"`
	Counts                RetireCounts    `json:"counts"`
	Findings              []RetireFinding `json:"findings"`
	DeviceWarnings        []string        `json:"device_warnings"`
	SuccessorWarnings     []string        `json:"successor_warnings"`
}

// RetireOptions configures a retirement readiness check.
type RetireOptions struct {
	Config    string
	Device    string
	Successor string
	Roots     []string
	Details   bool
	Services  bool
	Skip      []string
}

type wsGapKind int

const (
	wsGapFilesOnly wsGapKind = iota
	wsGapNewerOnDevice
	wsGapRepositoryWork
	wsGapMissingRepository
	wsGapCloneNeeded
	wsGapHeadDiffers
)

// wsRepoPair holds home-relative locations of one repository on both devices.
type wsRepoPair struct {
	DevicePath    string
	SuccessorPath string
	DeviceHead    *string
}

// wsGap is the machine-actionable form of every blocker/gap.
type wsGap struct {
	Kind       wsGapKind
	Root       string
	Paths      []string
	Repository wsRepoPair
	Dirty      bool
	Stashes    []string
	Tips       []string
	Ignored    []string
	Path       string
	Branch     string
}

type wsRetireAnalysis struct {
	Report            RetireReport
	Gaps              []wsGap
	SuccessorHome     string
	DeviceManifest    WorkspaceManifest
	SuccessorManifest WorkspaceManifest
}

func wsRetireReadiness(opts RetireOptions) (RetireReport, error) {
	analysis, err := wsAnalyzeRetire(opts)
	if err != nil {
		return RetireReport{}, err
	}
	return analysis.Report, nil
}

func wsAnalyzeRetire(opts RetireOptions) (wsRetireAnalysis, error) {
	if err := wsValidateDeviceName(opts.Device); err != nil {
		return wsRetireAnalysis{}, err
	}
	if err := wsValidateDeviceName(opts.Successor); err != nil {
		return wsRetireAnalysis{}, err
	}
	if opts.Device == opts.Successor {
		return wsRetireAnalysis{}, errors.New("the retiring device and its successor must differ")
	}
	home := os.Getenv("HOME")
	var roots []string
	if len(opts.Roots) == 0 {
		roots = slices.Clone(wsDefaultRoots)
	} else {
		roots = make([]string, 0, len(opts.Roots))
		for _, r := range opts.Roots {
			rel, ok := wsHomeRelative(r, home)
			if !ok {
				return wsRetireAnalysis{}, errors.New("retirement roots must be inside the home directory (~/...) so both devices agree")
			}
			roots = append(roots, "~/"+rel)
		}
	}
	skip := make([]string, 0, len(opts.Skip))
	for _, s := range opts.Skip {
		rel, ok := wsHomeRelative(s, home)
		if !ok {
			return wsRetireAnalysis{}, errors.New("--skip paths must be inside the home directory (~/...)")
		}
		skip = append(skip, rel)
	}

	device, err := wsLoadManifestForDevice(opts.Config, opts.Device, roots, true)
	if err != nil {
		return wsRetireAnalysis{}, err
	}
	successor, err := wsLoadManifestForDevice(opts.Config, opts.Successor, roots, true)
	if err != nil {
		return wsRetireAnalysis{}, err
	}

	findings := []RetireFinding{}
	var gaps []wsGap
	var counts RetireCounts

	for _, pair := range []struct {
		m    *WorkspaceManifest
		role string
	}{
		{&device, "device"},
		{&successor, "successor"},
	} {
		m, role := pair.m, pair.role
		if !wsEndpointCapable(m.Capabilities) {
			sugg := fmt.Sprintf("install this lmice build on %s (lmice tools roll lmice, or its package where the package manager installed lmice)", m.Device)
			findings = append(findings, wsBlocker(
				"endpoint-outdated",
				m.Device,
				fmt.Sprintf("the %s's lmice predates retirement checks, so stashes, local-only branches and ignored state cannot be verified", role),
				&sugg,
			))
		}
		if !m.Complete && role == "device" && wsIncompletenessSkipped(m, skip) {
			findings = append(findings, wsInfo(
				"scan-incomplete-skipped",
				m.Device,
				"only paths deliberately left behind with --skip could not be read",
			))
		} else if !m.Complete {
			sugg := "fix permissions or move the listed paths, then rerun"
			findings = append(findings, wsBlocker(
				"scan-incomplete",
				m.Device,
				fmt.Sprintf("the %s scan was incomplete: %s", role, wsUnreadWarnings(m.Warnings)),
				&sugg,
			))
		}
	}

	if finding, ok := wsJunkJudgedApart(&device, &successor); ok {
		findings = append(findings, finding)
	}
	for _, root := range device.Roots {
		if !root.Present {
			findings = append(findings, wsInfo(
				"root-absent",
				"~/"+root.RelativeHome,
				fmt.Sprintf("not present on %s", device.Device),
			))
		}
	}

	skipped := wsApplySkip(&device, skip)
	if skipped > 0 {
		locs := make([]string, len(skip))
		for i, s := range skip {
			locs[i] = "~/" + s
		}
		findings = append(findings, wsInfo(
			"skipped-by-request",
			strings.Join(locs, ", "),
			fmt.Sprintf("%d files and repositories deliberately left behind", skipped),
		))
	}

	if err := wsCheckRepositories(&opts, &device, &successor, &findings, &gaps, &counts); err != nil {
		return wsRetireAnalysis{}, err
	}
	wsCheckFiles(&device, &successor, opts.Details, &findings, &gaps, &counts)
	if opts.Services {
		wsCheckServices(&opts, &findings)
	}

	sort.Slice(findings, func(i, j int) bool {
		ri, rj := wsSeverityRank(findings[i].Severity), wsSeverityRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if findings[i].Code != findings[j].Code {
			return findings[i].Code < findings[j].Code
		}
		return findings[i].Location < findings[j].Location
	})
	for _, f := range findings {
		if f.Severity == "blocker" {
			counts.Blockers++
		} else if f.Severity == "warning" {
			counts.Warnings++
		}
	}

	successorHome := successor.Home
	deviceWarnings := slices.Clone(device.Warnings)
	if deviceWarnings == nil {
		deviceWarnings = []string{}
	}
	successorWarnings := slices.Clone(successor.Warnings)
	if successorWarnings == nil {
		successorWarnings = []string{}
	}
	successorManifest := successor
	wsApplySkip(&successorManifest, skip)

	report := RetireReport{
		SchemaVersion:         wsRetireReportSchema,
		Device:                opts.Device,
		Successor:             opts.Successor,
		ObservedAtUnixSeconds: wsObservedAtUnixSeconds(),
		Ready:                 counts.Blockers == 0,
		Roots:                 roots,
		Counts:                counts,
		Findings:              findings,
		DeviceWarnings:        deviceWarnings,
		SuccessorWarnings:     successorWarnings,
	}
	return wsRetireAnalysis{
		Report:            report,
		Gaps:              gaps,
		SuccessorHome:     successorHome,
		DeviceManifest:    device,
		SuccessorManifest: successorManifest,
	}, nil
}

type wsRepoWork struct {
	dirty   bool
	stashes []string
	tips    []string
	ignored []string
}

func (w *wsRepoWork) isEmpty() bool {
	return !w.dirty && len(w.stashes) == 0 && len(w.tips) == 0 && len(w.ignored) == 0
}

func wsCheckRepositories(
	opts *RetireOptions,
	device, successor *WorkspaceManifest,
	findings *[]RetireFinding,
	gaps *[]wsGap,
	counts *RetireCounts,
) error {
	type repoKey struct{ rootID, path string }
	succByPath := map[repoKey]*GitRepository{}
	succByRemote := map[string]*GitRepository{}
	for i := range successor.Repositories {
		r := &successor.Repositories[i]
		succByPath[repoKey{r.RootID, r.Path}] = r
		if r.Remote != nil {
			norm := wsNormalizeRemote(*r.Remote)
			if _, exists := succByRemote[norm]; !exists {
				succByRemote[norm] = r
			}
		}
	}
	hasFacts := slices.Contains(device.Capabilities, wsRetireFactsCapability)

	type pendingItem struct {
		repo        *GitRepository
		counterpart *GitRepository
		work        wsRepoWork
	}
	type probeItem struct {
		location    string
		repo        *GitRepository
		tips        []string
		counterpart *GitRepository
	}
	var pending []pendingItem
	var probes []probeItem

	for i := range device.Repositories {
		repo := &device.Repositories[i]
		counts.RepositoriesChecked++
		loc := wsRepoLocation(device, repo)
		counterpart := succByPath[repoKey{repo.RootID, repo.Path}]
		if counterpart == nil && repo.Remote != nil {
			counterpart = succByRemote[wsNormalizeRemote(*repo.Remote)]
		}

		if repo.Error != nil {
			detail := "Git status failed: " + *repo.Error
			if strings.HasPrefix(*repo.Error, wsGitOffPrefix) {
				detail = *repo.Error
			}
			*findings = append(*findings, wsBlocker("git-unreadable", loc, detail, nil))
			continue
		}

		if counterpart != nil && repo.Head != nil && counterpart.Head != nil && *repo.Head != *counterpart.Head &&
			repo.Branch != nil && counterpart.Branch != nil && *repo.Branch == *counterpart.Branch {
			mine := *repo.Head
			theirs := *counterpart.Head
			branch := *repo.Branch
			sugg := fmt.Sprintf("`lmice workspace carry` fast-forwards %s when it is behind", successor.Device)
			*findings = append(*findings, wsWarning(
				"head-differs",
				loc,
				fmt.Sprintf("%s is at %s here and %s on %s", branch, mine[:min(8, len(mine))], theirs[:min(8, len(theirs))], successor.Device),
				&sugg,
			))
			*gaps = append(*gaps, wsGap{
				Kind: wsGapHeadDiffers,
				Repository: wsRepoPair{
					DevicePath:    wsHomeRelativeRepo(device, repo),
					SuccessorPath: wsHomeRelativeRepo(successor, counterpart),
					DeviceHead:    repo.Head,
				},
				Branch: branch,
			})
		}

		var work wsRepoWork
		if repo.Dirty && wsDirtyTreePreserved(repo, counterpart) {
			sugg := fmt.Sprintf("see `git branch --list 'carry/*'` on %s", successor.Device)
			*findings = append(*findings, wsWarning(
				"uncommitted-changes-carried",
				loc,
				fmt.Sprintf("%d changed entries are uncommitted; %s keeps this exact working tree on a carry branch", repo.ChangedEntries, successor.Device),
				&sugg,
			))
		} else if repo.Dirty && wsDirtyTreeCarried(repo, counterpart) {
			sugg := fmt.Sprintf("commit them on %s when convenient", successor.Device)
			*findings = append(*findings, wsWarning(
				"uncommitted-changes-carried",
				loc,
				fmt.Sprintf("%d changed entries are uncommitted, but %s holds identical copies at the same commit", repo.ChangedEntries, successor.Device),
				&sugg,
			))
		} else if repo.Dirty {
			work.dirty = true
			sugg := fmt.Sprintf("commit and push on %s, or copy the working tree to %s", device.Device, successor.Device)
			*findings = append(*findings, wsBlocker(
				"uncommitted-changes",
				loc,
				fmt.Sprintf("%d changed entries (%d untracked) exist only in this working tree", repo.ChangedEntries, repo.UntrackedEntries),
				&sugg,
			))
		}

		if repo.StashEntries > 0 && wsStashesCarried(repo, counterpart) {
			*findings = append(*findings, wsWarning(
				"stashed-changes-carried",
				loc,
				fmt.Sprintf("%d stash entries, all present on %s", repo.StashEntries, successor.Device),
				nil,
			))
		} else if repo.StashEntries > 0 {
			work.stashes = slices.Clone(repo.StashCommits)
			sugg := "apply and commit them, or `git stash show -p` into a patch"
			*findings = append(*findings, wsBlocker(
				"stashed-changes",
				loc,
				fmt.Sprintf("%d stash entries", repo.StashEntries),
				&sugg,
			))
		}

		for _, ig := range repo.IgnoredState {
			carried := counterpart != nil && slices.Contains(counterpart.IgnoredState, ig)
			if !carried {
				work.ignored = append(work.ignored, ig)
				sugg := fmt.Sprintf("copy it by hand; Git will never carry it to %s", successor.Device)
				*findings = append(*findings, wsBlocker(
					"ignored-local-state",
					loc+"/"+ig,
					fmt.Sprintf("Git-ignored state (secrets or local data) is not on %s", successor.Device),
					&sugg,
				))
			}
		}

		tips := slices.Clone(repo.LocalOnlyTips)
		if !hasFacts && repo.Head != nil && (repo.Ahead > 0 || repo.Upstream == nil) {
			tips = append(tips, *repo.Head)
		}
		pending = append(pending, pendingItem{repo: repo, counterpart: counterpart, work: work})
		if len(tips) > 0 {
			probes = append(probes, probeItem{location: loc, repo: repo, tips: tips, counterpart: counterpart})
		} else if counterpart == nil && repo.Head == nil {
			*findings = append(*findings, wsInfo("empty-repository", loc, "no commits and no uncommitted files; nothing to carry"))
		} else if counterpart == nil {
			*gaps = append(*gaps, wsGap{
				Kind: wsGapCloneNeeded,
				Path: wsHomeRelativeRepo(device, repo),
			})
			var sugg *string
			if repo.Remote != nil {
				s := fmt.Sprintf("git clone %s %s", *repo.Remote, loc)
				sugg = &s
			}
			*findings = append(*findings, wsWarning(
				"clone-needed",
				loc,
				fmt.Sprintf("fully pushed, but no checkout exists on %s", successor.Device),
				sugg,
			))
		}
	}

	var wanted []wsCommitProbe
	for _, p := range probes {
		if p.counterpart != nil {
			wanted = append(wanted, wsCommitProbe{
				dir:  wsRepoDirectory(successor, p.counterpart),
				tips: p.tips,
			})
		}
	}
	present, err := wsProbeCommits(opts, successor.Device, wanted)
	if err != nil {
		return err
	}
	for _, p := range probes {
		var missing []string
		if p.counterpart != nil {
			dir := wsRepoDirectory(successor, p.counterpart)
			found := present[dir]
			for _, tip := range p.tips {
				if !found[tip] {
					missing = append(missing, tip)
				}
			}
		} else {
			missing = slices.Clone(p.tips)
		}
		if len(missing) == 0 {
			continue
		}
		for i := range pending {
			if pending[i].repo == p.repo {
				pending[i].work.tips = slices.Clone(missing)
				break
			}
		}
		shorts := make([]string, len(missing))
		for i, tip := range missing {
			shorts[i] = tip[:min(8, len(tip))]
		}
		short := strings.Join(shorts, ", ")
		count := max(p.repo.LocalOnlyCommits, uint64(len(missing)))
		var detail string
		if p.counterpart != nil {
			detail = fmt.Sprintf("%d local-only commits; branch tips %s are on no remote and not on %s", count, short, successor.Device)
		} else {
			detail = fmt.Sprintf("%d local-only commits (tips %s) and no checkout on %s", count, short, successor.Device)
		}
		sugg := fmt.Sprintf("no remote: copy the whole repository including .git to %s", successor.Device)
		if p.repo.Remote != nil {
			sugg = "push the branches (`git push --all`) or fetch them from the successor"
		}
		*findings = append(*findings, wsBlocker("unpushed-commits", p.location, detail, &sugg))
	}

	for _, item := range pending {
		if item.work.isEmpty() {
			continue
		}
		devPath := wsHomeRelativeRepo(device, item.repo)
		if item.counterpart != nil {
			*gaps = append(*gaps, wsGap{
				Kind: wsGapRepositoryWork,
				Repository: wsRepoPair{
					DevicePath:    devPath,
					SuccessorPath: wsHomeRelativeRepo(successor, item.counterpart),
					DeviceHead:    item.repo.Head,
				},
				Dirty:   item.work.dirty,
				Stashes: item.work.stashes,
				Tips:    item.work.tips,
				Ignored: item.work.ignored,
			})
		} else {
			*gaps = append(*gaps, wsGap{
				Kind: wsGapMissingRepository,
				Path: devPath,
			})
		}
	}
	return nil
}

var wsIncompleteMarkers = []string{
	"unreadable ",
	"safety limit",
	"could not be scanned",
	"non-UTF-8",
	"further warnings omitted",
	"is not present",
	"is not a directory",
}

func wsIncompletenessSkipped(m *WorkspaceManifest, skip []string) bool {
	if len(skip) == 0 {
		return false
	}
	skippedPath := func(w string) bool {
		rest, ok := strings.CutPrefix(w, "unreadable directory ")
		if !ok {
			rest, ok = strings.CutPrefix(w, "unreadable file ")
		}
		if !ok {
			return false
		}
		located := rest
		if idx := strings.LastIndex(rest, ": "); idx >= 0 {
			located = rest[:idx]
		}
		for _, root := range m.Roots {
			if tail, ok := strings.CutPrefix(located, root.ID); ok {
				p := root.RelativeHome + tail
				for _, prefix := range skip {
					if p == prefix || strings.HasPrefix(p, prefix+"/") {
						return true
					}
				}
			}
		}
		return false
	}
	for _, w := range m.Warnings {
		isIncomplete := false
		for _, marker := range wsIncompleteMarkers {
			if strings.Contains(w, marker) {
				isIncomplete = true
				break
			}
		}
		if isIncomplete && !skippedPath(w) {
			return false
		}
	}
	return true
}

func wsApplySkip(device *WorkspaceManifest, skip []string) int {
	if len(skip) == 0 {
		return 0
	}
	isSkipped := func(p string) bool {
		for _, prefix := range skip {
			if p == prefix || strings.HasPrefix(p, prefix+"/") {
				return true
			}
		}
		return false
	}
	roots := map[string]string{}
	for _, r := range device.Roots {
		roots[r.ID] = r.RelativeHome
	}
	homeRel := func(rootID, p string) string {
		r := roots[rootID]
		switch {
		case r == "":
			return p
		case p == "":
			return r
		default:
			return r + "/" + p
		}
	}
	before := len(device.Entries) + len(device.Repositories)
	keptEntries := make([]ManifestEntry, 0, len(device.Entries))
	for _, e := range device.Entries {
		if !isSkipped(homeRel(e.RootID, e.Path)) {
			keptEntries = append(keptEntries, e)
		}
	}
	device.Entries = keptEntries
	keptRepos := make([]GitRepository, 0, len(device.Repositories))
	for _, r := range device.Repositories {
		if !isSkipped(homeRel(r.RootID, r.Path)) {
			keptRepos = append(keptRepos, r)
		}
	}
	device.Repositories = keptRepos
	return before - len(device.Entries) - len(device.Repositories)
}

func wsCheckFiles(
	device, successor *WorkspaceManifest,
	details bool,
	findings *[]RetireFinding,
	gaps *[]wsGap,
	counts *RetireCounts,
) {
	roots := map[string]string{}
	for _, r := range device.Roots {
		roots[r.ID] = r.RelativeHome
	}
	succEntries := map[wsEntryKey]*ManifestEntry{}
	for i := range successor.Entries {
		e := &successor.Entries[i]
		succEntries[wsEntryKey{e.RootID, e.Path}] = e
	}
	onlyPaths := map[string][]string{}
	newerPaths := map[string][]string{}
	type onlyGroup struct {
		files uint64
		bytes uint64
		paths []string
	}
	type newerGroup struct {
		files uint64
		paths []string
	}
	onlyGroups := map[string]*onlyGroup{}
	newerGroups := map[string]*newerGroup{}

	for i := range device.Entries {
		entry := &device.Entries[i]
		if entry.Kind == "directory" ||
			wsIsInsideRepository(entry.RootID, entry.Path, device.Repositories) ||
			wsIsInsideRepository(entry.RootID, entry.Path, successor.Repositories) {
			continue
		}
		counts.FilesChecked++
		group := wsGroupLabel(device, entry)
		other, ok := succEntries[wsEntryKey{entry.RootID, entry.Path}]
		if !ok {
			rootRel := roots[entry.RootID]
			onlyPaths[rootRel] = append(onlyPaths[rootRel], entry.Path)
			counts.FilesOnlyOnDevice++
			counts.BytesOnlyOnDevice += entry.Size
			slot := onlyGroups[group]
			if slot == nil {
				slot = &onlyGroup{}
				onlyGroups[group] = slot
			}
			slot.files++
			slot.bytes += entry.Size
			if len(slot.paths) < wsMaxListedPaths {
				slot.paths = append(slot.paths, entry.Path)
			}
			continue
		}
		if wsStrPtrEqual(other.Digest, entry.Digest) || other.Kind != entry.Kind {
			continue
		}
		var mine, theirs uint64
		if entry.ModifiedAtUnixSeconds != nil {
			mine = *entry.ModifiedAtUnixSeconds
		}
		if other.ModifiedAtUnixSeconds != nil {
			theirs = *other.ModifiedAtUnixSeconds
		}
		if entry.Size != other.Size || mine > theirs+wsMtimeToleranceSecond {
			if mine+wsMtimeToleranceSecond < theirs {
				counts.FilesOlderOnDevice++
				continue
			}
			if wsSiblingCarried(device, entry, succEntries) {
				counts.FilesOlderOnDevice++
				continue
			}
			rootRel := roots[entry.RootID]
			newerPaths[rootRel] = append(newerPaths[rootRel], entry.Path)
			counts.FilesNewerOnDevice++
			slot := newerGroups[group]
			if slot == nil {
				slot = &newerGroup{}
				newerGroups[group] = slot
			}
			slot.files++
			if len(slot.paths) < wsMaxListedPaths {
				slot.paths = append(slot.paths, entry.Path)
			}
		} else {
			counts.FilesOlderOnDevice++
		}
	}

	onlyKeys := wsSortedMapKeys(onlyPaths)
	for _, r := range onlyKeys {
		*gaps = append(*gaps, wsGap{Kind: wsGapFilesOnly, Root: r, Paths: onlyPaths[r]})
	}
	newerKeys := wsSortedMapKeys(newerPaths)
	for _, r := range newerKeys {
		*gaps = append(*gaps, wsGap{Kind: wsGapNewerOnDevice, Root: r, Paths: newerPaths[r]})
	}

	for _, group := range wsSortedMapKeys(onlyGroups) {
		slot := onlyGroups[group]
		sugg := fmt.Sprintf("lmice workspace carry %s --to %s (copies them where absent, junk left out)", device.Device, successor.Device)
		*findings = append(*findings, wsBlocker(
			"files-only-on-device",
			group,
			wsWithPaths(fmt.Sprintf("%d files (%s) missing on %s", slot.files, wsHumanBytes(slot.bytes), successor.Device), details, slot.paths),
			&sugg,
		))
	}
	for _, group := range wsSortedMapKeys(newerGroups) {
		slot := newerGroups[group]
		sugg := fmt.Sprintf("review, then lmice workspace carry %s --to %s (newer copies land beside the originals as *.from-%s.*; --replace-older replaces them, the older kept in the carry archive)", device.Device, successor.Device, device.Device)
		*findings = append(*findings, wsBlocker(
			"newer-on-device",
			group,
			wsWithPaths(fmt.Sprintf("%d files differ and are newer here than on %s", slot.files, successor.Device), details, slot.paths),
			&sugg,
		))
	}
}

const wsServicesScript = `
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print "system:" $1}'
  systemctl --user list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print "user:" $1}'
fi
if command -v docker >/dev/null 2>&1; then
  docker ps --format 'docker:{{.Names}}' 2>/dev/null
fi
if command -v launchctl >/dev/null 2>&1 && test "$(uname)" = Darwin; then
  launchctl list 2>/dev/null | awk 'NR > 1 && $1 != "-" && $3 !~ /^com\.apple\./ && $3 !~ /^application\./ {print "launchd:" $3}'
fi
true
`

func wsCheckServices(opts *RetireOptions, findings *[]RetireFinding) {
	collect := func(device string) (map[string]bool, bool) {
		local, err := wsIsLocalDevice(opts.Config, device)
		if err != nil {
			return nil, false
		}
		out, err := wsRunDeviceScript(opts.Config, device, local, wsServicesScript, wsProbeOutputLimit, wsProbeTimeout)
		if err != nil {
			return nil, false
		}
		set := map[string]bool{}
		for _, line := range strings.Split(out, "\n") {
			if t := strings.TrimSpace(line); t != "" {
				set[t] = true
			}
		}
		return set, true
	}
	mine, ok1 := collect(opts.Device)
	theirs, ok2 := collect(opts.Successor)
	if !ok1 || !ok2 {
		*findings = append(*findings, wsWarning(
			"services-unknown",
			opts.Device,
			"running services could not be listed on one of the devices",
			nil,
		))
		return
	}
	var only []string
	for svc := range mine {
		if !theirs[svc] {
			only = append(only, svc)
		}
	}
	sort.Strings(only)
	for _, svc := range only {
		*findings = append(*findings, wsWarning(
			"service-only-on-device",
			svc,
			fmt.Sprintf("runs on %s but not on %s; confirm it is unneeded or migrated", opts.Device, opts.Successor),
			nil,
		))
	}
}

type wsCommitProbe struct {
	dir  string
	tips []string
}

func wsProbeCommits(opts *RetireOptions, successor string, wanted []wsCommitProbe) (map[string]map[string]bool, error) {
	present := map[string]map[string]bool{}
	type tipRef struct {
		dir string
		tip string
	}
	var tips []tipRef
	for _, w := range wanted {
		for _, tip := range w.tips {
			if wsAllASCIIHex(tip) {
				tips = append(tips, tipRef{dir: w.dir, tip: tip})
			}
		}
	}
	if len(tips) == 0 {
		return present, nil
	}
	questions := make([]wsRelateQuestion, len(tips))
	for i, tr := range tips {
		questions[i] = wsRelateQuestion{Path: tr.dir, A: tr.tip, B: tr.tip}
	}
	here, err := wsIsLocalDevice(opts.Config, successor)
	if err != nil {
		return nil, err
	}
	answers, err := wsRelate(opts.Config, successor, here, questions, 0)
	if err != nil {
		return nil, fmt.Errorf("check which commits are on %s: %v", successor, err)
	}
	for i, tr := range tips {
		if answers[i].holdsBoth() {
			if present[tr.dir] == nil {
				present[tr.dir] = map[string]bool{}
			}
			present[tr.dir][tr.tip] = true
		}
	}
	return present, nil
}

func wsAllASCIIHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
			return false
		}
	}
	return true
}

func wsDirtyTreePreserved(repo, counterpart *GitRepository) bool {
	if repo.DirtyTree == nil || counterpart == nil {
		return false
	}
	return slices.Contains(counterpart.CarryTrees, *repo.DirtyTree)
}

func wsCarriedSiblingName(p, device string) string {
	dir, name := "", p
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		dir, name = p[:idx], p[idx+1:]
	}
	renamed := name + ".from-" + device
	if idx := strings.LastIndexByte(name, '.'); idx > 0 {
		renamed = fmt.Sprintf("%s.from-%s.%s", name[:idx], device, name[idx+1:])
	}
	if dir != "" {
		return dir + "/" + renamed
	}
	return renamed
}

type wsEntryKey struct{ rootID, path string }

func wsSiblingCarried(device *WorkspaceManifest, entry *ManifestEntry, succEntries map[wsEntryKey]*ManifestEntry) bool {
	sibling := wsCarriedSiblingName(entry.Path, device.Device)
	other, ok := succEntries[wsEntryKey{entry.RootID, sibling}]
	return ok && other.Size == entry.Size && wsStrPtrEqual(other.Digest, entry.Digest)
}

func wsDirtyTreeCarried(repo, counterpart *GitRepository) bool {
	if counterpart == nil || repo.DirtyFingerprints == nil || counterpart.DirtyFingerprints == nil {
		return false
	}
	if repo.Head == nil || counterpart.Head == nil || *repo.Head != *counterpart.Head {
		return false
	}
	theirs := map[string]bool{}
	for _, fp := range counterpart.DirtyFingerprints {
		theirs[fp] = true
	}
	for _, fp := range repo.DirtyFingerprints {
		if !theirs[fp] {
			return false
		}
	}
	return true
}

func wsStashesCarried(repo, counterpart *GitRepository) bool {
	if counterpart == nil {
		return false
	}
	if uint64(len(repo.StashCommits)) != repo.StashEntries {
		return false
	}
	for _, c := range repo.StashCommits {
		if !slices.Contains(counterpart.StashCommits, c) {
			return false
		}
	}
	return true
}

func wsRepoLocation(m *WorkspaceManifest, r *GitRepository) string {
	rel := ""
	for _, root := range m.Roots {
		if root.ID == r.RootID {
			rel = root.RelativeHome
			break
		}
	}
	return wsJoinLocation(rel, r.Path)
}

func wsGroupLabel(m *WorkspaceManifest, e *ManifestEntry) string {
	rel := ""
	for _, root := range m.Roots {
		if root.ID == e.RootID {
			rel = root.RelativeHome
			break
		}
	}
	parts := strings.Split(e.Path, "/")
	if len(parts) > 0 {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 2 {
		parts = parts[:2]
	}
	return wsJoinLocation(rel, strings.Join(parts, "/"))
}

func wsJoinLocation(rel, p string) string {
	base := "~/" + rel
	if rel == "" {
		base = "~"
	}
	if p == "" {
		return base
	}
	return base + "/" + p
}

func wsWithPaths(detail string, details bool, paths []string) string {
	if !details || len(paths) == 0 {
		return detail
	}
	return detail + ": " + strings.Join(paths, ", ")
}

func wsSeverityRank(sev string) int {
	switch sev {
	case "blocker":
		return 0
	case "warning":
		return 1
	default:
		return 2
	}
}

func wsBlocker(code, location, detail string, suggestion *string) RetireFinding {
	return RetireFinding{Severity: "blocker", Code: code, Location: location, Detail: detail, Suggestion: suggestion}
}

func wsWarning(code, location, detail string, suggestion *string) RetireFinding {
	return RetireFinding{Severity: "warning", Code: code, Location: location, Detail: detail, Suggestion: suggestion}
}

func wsInfo(code, location, detail string) RetireFinding {
	return RetireFinding{Severity: "info", Code: code, Location: location, Detail: detail}
}

func wsJunkJudgedApart(device, successor *WorkspaceManifest) (RetireFinding, bool) {
	hasJunk := func(m *WorkspaceManifest) bool {
		return slices.Contains(m.Capabilities, wsJunkCapability)
	}
	var with, without *WorkspaceManifest
	switch {
	case hasJunk(device) && !hasJunk(successor):
		with, without = device, successor
	case !hasJunk(device) && hasJunk(successor):
		with, without = successor, device
	default:
		return RetireFinding{}, false
	}
	a, hasProv := bridgeFor(componentsDir(), wsJunkCapability, nil)
	by := "the files.junk integration"
	if hasProv {
		by = cmp.Or(a.Name, a.Command)
	}
	var sugg string
	if hasProv {
		sugg = fmt.Sprintf("install or update %s on %s: %s (its manifest's warnings say why where it could not judge)",
			by, without.Device, strings.ReplaceAll(a.Install, "{device}", without.Device))
	} else {
		sugg = fmt.Sprintf("see the warnings of %s's manifest", without.Device)
	}
	return wsWarning(
		"junk-judged-apart",
		without.Device,
		fmt.Sprintf("%s left out what %s calls junk, %s left out lmice's own folder names (build, dist, vendor, target, ...), so files in such folders can show as missing on one side",
			with.Device, by, without.Device),
		&sugg,
	), true
}

func wsUnreadWarnings(warnings []string) string {
	switch len(warnings) {
	case 0:
		return "no warning says why"
	case 1:
		return warnings[0]
	case 2:
		return fmt.Sprintf("%s; %s", warnings[0], warnings[1])
	default:
		return fmt.Sprintf("%s; %s; and %d more", warnings[0], warnings[1], len(warnings)-2)
	}
}

func wsStrPtrEqual(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func wsSortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
