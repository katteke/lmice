package main

// Sync and Switch: keep two devices level in both directions, and move
// today's work from one device to another to continue there. Built on
// carry's planner and executor. Never deletes.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/toml"
)

const (
	wsSyncSchema          = "linuxmice.workspace.sync.v1"
	wsBaselineSchema      = "linuxmice.workspace.sync-baseline.v1"
	wsSwitchSchema        = "linuxmice.workspace.switch.v1"
	wsDeletionsNote       = "deletions do not propagate: a file or repository removed on one device comes back from the other on the next sync"
	wsCodeOnlyNote        = "commits only: checkouts strictly behind are fast-forwarded; repositories on one side only, loose files, ignored files (such as .env) and conflicting files are left alone"
	wsSharedParent        = "Documents"
	wsSharedListingLimit  = 256 * 1024
	wsSharedListingTimout = 60 * time.Second
)

// SyncOptions configures `lmice workspace sync`.
type SyncOptions struct {
	Config   string
	First    string
	Second   string
	Roots    []string
	Skip     []string
	CarryWip bool
	CodeOnly bool
	Execute  bool
}

// SyncReport is the JSON output of `lmice workspace sync`.
type SyncReport struct {
	SchemaVersion         string            `json:"schema_version"`
	Devices               [2]string         `json:"devices"`
	ObservedAtUnixSeconds uint64            `json:"observed_at_unix_seconds"`
	Executed              bool              `json:"executed"`
	CarryWip              bool              `json:"carry_wip"`
	CodeOnly              bool              `json:"code_only"`
	Roots                 []string          `json:"roots"`
	Baseline              SyncBaselineState `json:"baseline"`
	Directions            []SyncDirection   `json:"directions"`
	NeedsAttention        []SyncAttention   `json:"needs_attention"`
	InSync                *bool             `json:"in_sync"`
	RemainingSteps        *uint64           `json:"remaining_steps"`
	Notes                 []string          `json:"notes"`
}

// SyncBaselineState describes the per-pair baseline file state.
type SyncBaselineState struct {
	Path    string `json:"path"`
	Found   bool   `json:"found"`
	Written bool   `json:"written"`
}

// SyncDirection is one half of a two-way sync.
type SyncDirection struct {
	From        string            `json:"from"`
	To          string            `json:"to"`
	Operation   string            `json:"operation"`
	Provisional bool              `json:"provisional"`
	Steps       []CarryStepReport `json:"steps"`
}

// SyncAttention is an item sync leaves for a person.
type SyncAttention struct {
	Kind     string `json:"kind"`
	Device   string `json:"device"`
	Location string `json:"location"`
	Detail   string `json:"detail"`
}

// wsFileStates maps home-relative path to [size, mtime].
type wsFileStates map[string]wsFileState

type wsFileState [2]uint64

// encoding/json silently pads or truncates fixed arrays. A malformed
// baseline can change which side appears to have edited a file. Parse each
// pair without allocating a temporary slice for every path in a large sync.
func (s *wsFileState) UnmarshalJSON(data []byte) error {
	if len(data) < 5 || data[0] != '[' || data[len(data)-1] != ']' {
		return errors.New("expected [size, mtime] in sync baseline")
	}
	left, right, ok := strings.Cut(string(data[1:len(data)-1]), ",")
	size, e1 := strconv.ParseUint(strings.TrimSpace(left), 10, 64)
	mtime, e2 := strconv.ParseUint(strings.TrimSpace(right), 10, 64)
	if !ok || e1 != nil || e2 != nil {
		return errors.New("invalid [size, mtime] in sync baseline")
	}
	*s = wsFileState{size, mtime}
	return nil
}

type wsBaseline struct {
	SchemaVersion        string                  `json:"schema_version"`
	UpdatedAtUnixSeconds uint64                  `json:"updated_at_unix_seconds"`
	Devices              map[string]wsFileStates `json:"devices"`
	Conflicts            []string                `json:"conflicts"`
}

func (b *wsBaseline) conflictSet() map[string]bool {
	set := map[string]bool{}
	for _, c := range b.Conflicts {
		set[c] = true
	}
	return set
}

type wsAncestry int

const (
	wsAncestryPeerBehind wsAncestry = iota
	wsAncestryDeviceBehind
	wsAncestryDiverged
)

type wsDirectionPlan struct {
	Transport wsTransport
	Steps     []wsCarryStep
	Attention []SyncAttention
}

type wsPairSettings struct {
	Devices [2]string
	Roots   []string
	Skip    []string
}

type wsSharedRoots struct {
	Roots []string
	Notes []string
}

func wsSyncWorkspaces(opts SyncOptions) (SyncReport, error) {
	var a, b string
	if opts.Second != "" {
		a, b = opts.First, opts.Second
	} else {
		local, err := wsLocalFleetDevice(opts.Config)
		if err != nil {
			return SyncReport{}, err
		}
		a, b = local, opts.First
	}
	if err := wsValidateDeviceName(a); err != nil {
		return SyncReport{}, err
	}
	if err := wsValidateDeviceName(b); err != nil {
		return SyncReport{}, err
	}
	if a == b {
		return SyncReport{}, errors.New("sync needs two different devices")
	}

	settingsPath, pair, err := wsPairSettingsLoad(a, b)
	if err != nil {
		return SyncReport{}, err
	}
	var skip []string
	if pair != nil {
		skip = append(skip, pair.Skip...)
	}
	skip = append(skip, opts.Skip...)

	var sharedNotes []string
	var roots []string
	switch {
	case len(opts.Roots) > 0:
		roots = slices.Clone(opts.Roots)
	case pair != nil && len(pair.Roots) > 0:
		roots = slices.Clone(pair.Roots)
	default:
		shared, err := wsSharedRootsFetch(opts.Config, a, b, skip)
		if err != nil {
			return SyncReport{}, err
		}
		sharedNotes = shared.Notes
		roots = shared.Roots
	}

	analyzeDir := func(from, to string) (wsRetireAnalysis, error) {
		return wsAnalyzeRetire(RetireOptions{
			Config:    opts.Config,
			Device:    from,
			Successor: to,
			Roots:     roots,
			Details:   false,
			Services:  false,
			Skip:      skip,
		})
	}

	basePath := wsBaselinePath(a, b)
	baseline, err := wsLoadBaseline(basePath)
	if err != nil {
		return SyncReport{}, err
	}

	forward, err := analyzeDir(a, b)
	if err != nil {
		return SyncReport{}, err
	}
	if off := wsGitManagementOff(&forward); off != "" {
		return SyncReport{}, fmt.Errorf("%s; nothing was copied or moved", off)
	}
	syncedRoots := slices.Clone(forward.Report.Roots)
	conflicts := map[string]bool{}
	if !opts.CodeOnly {
		conflicts = wsFindConflicts(a, b, &forward, baseline)
	}
	forwardPlan, err := wsPlanDirection(&opts, a, b, &forward, conflicts)
	if err != nil {
		return SyncReport{}, err
	}

	notes := []string{wsDeletionsNote}
	notes = append(notes, sharedNotes...)
	if opts.CodeOnly {
		notes = append(notes, wsCodeOnlyNote)
	}
	if pair != nil {
		notes = append(notes, fmt.Sprintf("pair settings from %s: %d skipped path(s)", settingsPath, len(skip)))
	}

	report := SyncReport{
		SchemaVersion:         wsSyncSchema,
		Devices:               [2]string{a, b},
		ObservedAtUnixSeconds: wsObservedAtUnixSeconds(),
		Executed:              opts.Execute,
		CarryWip:              opts.CarryWip,
		CodeOnly:              opts.CodeOnly,
		Roots:                 syncedRoots,
		Baseline: SyncBaselineState{
			Path:    basePath,
			Found:   baseline != nil,
			Written: false,
		},
		Directions:     []SyncDirection{},
		NeedsAttention: []SyncAttention{},
		Notes:          notes,
	}

	if !opts.Execute {
		backward, err := analyzeDir(b, a)
		if err != nil {
			return SyncReport{}, err
		}
		backwardPlan, err := wsPlanDirection(&opts, b, a, &backward, conflicts)
		if err != nil {
			return SyncReport{}, err
		}
		attention := wsConflictAttention(a, b, conflicts)
		for _, pairPlan := range []struct {
			plan        wsDirectionPlan
			provisional bool
		}{
			{forwardPlan, false},
			{backwardPlan, true},
		} {
			attention = append(attention, pairPlan.plan.Attention...)
			steps := make([]CarryStepReport, len(pairPlan.plan.Steps))
			for i, s := range pairPlan.plan.Steps {
				steps[i] = wsPlannedStep(s, "planned")
			}
			report.Directions = append(report.Directions, SyncDirection{
				From:        pairPlan.plan.Transport.Device,
				To:          pairPlan.plan.Transport.Successor,
				Operation:   pairPlan.plan.Transport.Operation,
				Provisional: pairPlan.provisional,
				Steps:       steps,
			})
		}
		report.NeedsAttention = wsDeduplicateAttention(attention)
		return report, nil
	}

	var failures []SyncAttention
	if err := wsExecuteDirection(&opts, forwardPlan, &report, &failures); err != nil {
		return SyncReport{}, err
	}
	backward, err := analyzeDir(b, a)
	if err != nil {
		return SyncReport{}, err
	}
	backwardPlan, err := wsPlanDirection(&opts, b, a, &backward, conflicts)
	if err != nil {
		return SyncReport{}, err
	}
	if err := wsExecuteDirection(&opts, backwardPlan, &report, &failures); err != nil {
		return SyncReport{}, err
	}

	afterForward, err := analyzeDir(a, b)
	if err != nil {
		return SyncReport{}, err
	}
	afterBackward, err := analyzeDir(b, a)
	if err != nil {
		return SyncReport{}, err
	}
	remainingConflicts := map[string]bool{}
	if !opts.CodeOnly {
		remainingConflicts = wsFindConflicts(a, b, &afterForward, baseline)
	}
	attention := wsConflictAttention(a, b, remainingConflicts)
	var remaining uint64
	for _, check := range []struct {
		from, to string
		analysis *wsRetireAnalysis
	}{
		{a, b, &afterForward},
		{b, a, &afterBackward},
	} {
		plan, err := wsPlanDirection(&opts, check.from, check.to, check.analysis, remainingConflicts)
		if err != nil {
			return SyncReport{}, err
		}
		remaining += uint64(len(plan.Steps))
		attention = append(attention, plan.Attention...)
	}
	attention = append(attention, failures...)
	report.NeedsAttention = wsDeduplicateAttention(attention)
	report.RemainingSteps = &remaining
	inSync := remaining == 0 && len(report.NeedsAttention) == 0
	report.InSync = &inSync

	if len(failures) == 0 && !opts.CodeOnly {
		next := wsNextBaseline(baseline, a, b, &afterForward, syncedRoots, remainingConflicts)
		raw, err := json.MarshalIndent(next, "", "  ")
		if err != nil {
			return SyncReport{}, err
		}
		if err := wsWritePrivateFile(basePath, raw); err != nil {
			return SyncReport{}, err
		}
		report.Baseline.Written = true
	}
	if err := wsSaveSyncReport(&report); err != nil {
		return SyncReport{}, err
	}
	return report, nil
}

func wsGitManagementOff(analysis *wsRetireAnalysis) string {
	for _, m := range []*WorkspaceManifest{&analysis.DeviceManifest, &analysis.SuccessorManifest} {
		for i := range m.Repositories {
			if m.Repositories[i].Error != nil && strings.HasPrefix(*m.Repositories[i].Error, wsGitOffPrefix) {
				return fmt.Sprintf("%s: %s", m.Device, *m.Repositories[i].Error)
			}
		}
	}
	return ""
}

func wsExecuteDirection(opts *SyncOptions, plan wsDirectionPlan, report *SyncReport, failures *[]SyncAttention) error {
	from, to := plan.Transport.Device, plan.Transport.Successor
	report.Directions = append(report.Directions, SyncDirection{
		From:        from,
		To:          to,
		Operation:   plan.Transport.Operation,
		Provisional: false,
		Steps:       []CarryStepReport{},
	})
	dirIdx := len(report.Directions) - 1
	for _, step := range plan.Steps {
		status, output := wsRunCarryStep(opts.Config, from, to, &step)
		if status == "failed" {
			*failures = append(*failures, SyncAttention{
				Kind:     "step-failed",
				Device:   from,
				Location: step.Location,
				Detail:   fmt.Sprintf("%s toward %s failed; see the step output", step.Action, to),
			})
		} else if step.Action == "fast-forward" && (strings.Contains(output, "left as is") || strings.Contains(output, "refused")) {
			lines := strings.Split(strings.TrimRight(output, "\n"), "\n")
			last := ""
			if len(lines) > 0 {
				last = lines[len(lines)-1]
			}
			*failures = append(*failures, SyncAttention{
				Kind:     "fast-forward-refused",
				Device:   to,
				Location: step.Location,
				Detail:   last,
			})
		}
		entry := wsPlannedStep(step, status)
		entry.Output = output
		report.Directions[dirIdx].Steps = append(report.Directions[dirIdx].Steps, entry)
		if err := wsSaveSyncReport(report); err != nil {
			return err
		}
	}
	return nil
}

func wsPlannedStep(step wsCarryStep, status string) CarryStepReport {
	return CarryStepReport{
		Action:   step.Action,
		Location: step.Location,
		Detail:   step.Detail,
		Status:   status,
	}
}

func wsCodeOnlySteps(steps []wsCarryStep) []wsCarryStep {
	var out []wsCarryStep
	for _, s := range steps {
		if s.Action == "fast-forward" {
			out = append(out, s)
		}
	}
	return out
}

func wsPlanDirection(opts *SyncOptions, from, to string, analysis *wsRetireAnalysis, conflicts map[string]bool) (wsDirectionPlan, error) {
	transport, err := wsNewTransport(opts.Config, from, to, analysis.SuccessorHome)
	if err != nil {
		return wsDirectionPlan{}, err
	}
	ancestry, err := wsClassifyHeads(opts.Config, from, to, analysis)
	if err != nil {
		return wsDirectionPlan{}, err
	}
	gaps, attention := wsFilterGaps(analysis.Gaps, from, to, conflicts, ancestry, opts.CarryWip)
	for _, f := range analysis.Report.Findings {
		if f.Severity == "blocker" && slices.Contains(wsUncarriable, f.Code) {
			attention = append(attention, SyncAttention{
				Kind:     f.Code,
				Device:   from,
				Location: f.Location,
				Detail:   f.Detail,
			})
		}
	}
	scope := wsPlanScope{GitWork: opts.CarryWip, PushedRepositories: true}
	if !opts.CodeOnly {
		transport.LeaveOut = wsLeaveOutFor(opts.Config, from, &analysis.DeviceManifest, gaps, scope)
	}
	steps, err := wsPlanScoped(gaps, &transport, scope)
	if err != nil {
		return wsDirectionPlan{}, err
	}
	if opts.CodeOnly {
		steps = wsCodeOnlySteps(steps)
	} else {
		steps = append(steps, wsConflictSteps(&transport, &analysis.DeviceManifest, &analysis.SuccessorManifest, conflicts)...)
	}
	return wsDirectionPlan{
		Transport: transport,
		Steps:     steps,
		Attention: attention,
	}, nil
}

func wsFilterGaps(
	gaps []wsGap,
	from, to string,
	conflicts map[string]bool,
	ancestry map[string]wsAncestry,
	carryWip bool,
) ([]wsGap, []SyncAttention) {
	var kept []wsGap
	var attention []SyncAttention
	item := func(kind, p, detail string) SyncAttention {
		return SyncAttention{
			Kind:     kind,
			Device:   from,
			Location: "~/" + p,
			Detail:   detail,
		}
	}
	for _, g := range gaps {
		switch g.Kind {
		case wsGapHeadDiffers:
			anc, ok := ancestry[g.Repository.DevicePath]
			if ok && anc == wsAncestryPeerBehind {
				kept = append(kept, g)
			} else if ok && anc == wsAncestryDeviceBehind {
				// Other direction fast-forwards it.
			} else {
				hint := " (or rerun with --carry-wip for a carry/ branch)"
				if carryWip {
					hint = ""
				}
				att := item("diverged", g.Repository.DevicePath,
					fmt.Sprintf("%s has new commits on both devices; merge or rebase by hand%s", g.Branch, hint))
				att.Device = wsPairLabel(from, to)
				attention = append(attention, att)
			}
		case wsGapRepositoryWork:
			if !carryWip {
				if g.Dirty {
					attention = append(attention, item("dirty", g.Repository.DevicePath,
						fmt.Sprintf("uncommitted work on %s; commit it, then sync again", from)))
				}
				if len(g.Stashes) > 0 {
					attention = append(attention, item("stashes", g.Repository.DevicePath,
						fmt.Sprintf("%d stash(es) exist only on %s", len(g.Stashes), from)))
				}
				branches := 0
				for _, tip := range g.Tips {
					if g.Repository.DeviceHead == nil || tip != *g.Repository.DeviceHead {
						branches++
					}
				}
				if branches > 0 {
					attention = append(attention, item("local-only-branches", g.Repository.DevicePath,
						fmt.Sprintf("%d branch tip(s) exist only on %s; push them to a remote or rerun with --carry-wip", branches, from)))
				}
			}
			kept = append(kept, g)
		case wsGapFilesOnly:
			var filtered []string
			for _, p := range g.Paths {
				if !wsIsSiblingFor(p, to) {
					filtered = append(filtered, p)
				}
			}
			if len(filtered) > 0 {
				kept = append(kept, wsGap{Kind: wsGapFilesOnly, Root: g.Root, Paths: filtered})
			}
		case wsGapNewerOnDevice:
			var filtered []string
			for _, p := range g.Paths {
				if !conflicts[wsJoinPath(g.Root, p)] {
					filtered = append(filtered, p)
				}
			}
			if len(filtered) > 0 {
				kept = append(kept, wsGap{Kind: wsGapNewerOnDevice, Root: g.Root, Paths: filtered})
			}
		default:
			kept = append(kept, g)
		}
	}
	return kept, attention
}

func wsIsSiblingFor(p, device string) bool {
	name := p
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		name = p[idx+1:]
	}
	marker := ".from-" + device
	return strings.HasSuffix(name, marker) || strings.Contains(name, marker+".")
}

func wsConflictSteps(transport *wsTransport, device, successor *WorkspaceManifest, conflicts map[string]bool) []wsCarryStep {
	present := wsFileStatesOf(successor, device)
	byRoot := map[string][]string{}
	for _, p := range wsSortedMapKeys(conflicts) {
		if _, exists := present[wsCarriedSiblingName(p, transport.Device)]; exists {
			continue
		}
		bestRoot := ""
		for _, r := range device.Roots {
			if strings.HasPrefix(p, r.RelativeHome+"/") && len(r.RelativeHome) > len(bestRoot) {
				bestRoot = r.RelativeHome
			}
		}
		if bestRoot == "" {
			continue
		}
		byRoot[bestRoot] = append(byRoot[bestRoot], p[len(bestRoot)+1:])
	}
	var steps []wsCarryStep
	for _, root := range wsSortedMapKeys(byRoot) {
		paths := byRoot[root]
		steps = append(steps, wsCarryStep{
			Action:          "place-conflict-copies",
			Location:        "~/" + root,
			Detail:          fmt.Sprintf("%d file(s) changed on both devices; %s's copy goes beside the original as *.from-%s.*", len(paths), transport.Device, transport.Device),
			DeviceScript:    wsNewerCopiesScript(transport, root, paths),
			HasDeviceScript: true,
		})
	}
	return steps
}

func wsConflictAttention(a, b string, conflicts map[string]bool) []SyncAttention {
	var out []SyncAttention
	for _, p := range wsSortedMapKeys(conflicts) {
		base := p
		if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
			base = p[idx+1:]
		}
		out = append(out, SyncAttention{
			Kind:     "conflict",
			Device:   wsPairLabel(a, b),
			Location: "~/" + p,
			Detail: fmt.Sprintf("changed on both devices since the last sync; each keeps its own copy and the other's beside it as %s; put the content you want in the original, delete the .from- copies, then sync",
				wsCarriedSiblingName(base, "DEVICE")),
		})
	}
	return out
}

func wsPairLabel(a, b string) string {
	if a <= b {
		return a + "+" + b
	}
	return b + "+" + a
}

func wsDeduplicateAttention(items []SyncAttention) []SyncAttention {
	if len(items) == 0 {
		return []SyncAttention{}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		if items[i].Device != items[j].Device {
			return items[i].Device < items[j].Device
		}
		if items[i].Location != items[j].Location {
			return items[i].Location < items[j].Location
		}
		return items[i].Detail < items[j].Detail
	})
	return slices.Compact(items)
}

func wsClassifyHeads(config, from, to string, analysis *wsRetireAnalysis) (map[string]wsAncestry, error) {
	peerHeads := wsRepoHeads(&analysis.SuccessorManifest)
	type pair struct {
		devPath  string
		succPath string
		mine     string
		theirs   string
	}
	var pairs []pair
	for _, g := range analysis.Gaps {
		if g.Kind != wsGapHeadDiffers {
			continue
		}
		theirs, ok := peerHeads[g.Repository.SuccessorPath]
		if !ok || g.Repository.DeviceHead == nil {
			continue
		}
		mine := *g.Repository.DeviceHead
		if wsIsObjectID(mine) && wsIsObjectID(theirs) {
			pairs = append(pairs, pair{
				devPath:  g.Repository.DevicePath,
				succPath: g.Repository.SuccessorPath,
				mine:     mine,
				theirs:   theirs,
			})
		}
	}
	out := map[string]wsAncestry{}
	if len(pairs) == 0 {
		return out, nil
	}
	herePairs := make([][2]string, len(pairs))
	therePairs := make([][2]string, len(pairs))
	for i, p := range pairs {
		herePairs[i] = [2]string{p.devPath, p.theirs}
		therePairs[i] = [2]string{p.succPath, p.mine}
	}
	here, err := wsContainsProbe(config, from, herePairs)
	if err != nil {
		return nil, err
	}
	there, err := wsContainsProbe(config, to, therePairs)
	if err != nil {
		return nil, err
	}
	for i, p := range pairs {
		switch {
		case there[i]:
			out[p.devPath] = wsAncestryDeviceBehind
		case here[i]:
			out[p.devPath] = wsAncestryPeerBehind
		default:
			out[p.devPath] = wsAncestryDiverged
		}
	}
	return out, nil
}

func wsContainsProbe(config, device string, pairs [][2]string) (map[int]bool, error) {
	questions := make([]wsRelateQuestion, len(pairs))
	for i, p := range pairs {
		questions[i] = wsRelateQuestion{Path: "~/" + p[0], A: p[1], B: "HEAD"}
	}
	here, err := wsIsLocalDevice(config, device)
	if err != nil {
		return nil, err
	}
	answers, err := wsRelate(config, device, here, questions, 0)
	if err != nil {
		return nil, fmt.Errorf("compare commits on %s: %v", device, err)
	}
	found := map[int]bool{}
	for i, ans := range answers {
		if ans.aInB() {
			found[i] = true
		}
	}
	return found, nil
}

func wsRepoHeads(m *WorkspaceManifest) map[string]string {
	roots := wsRootPaths(m)
	out := map[string]string{}
	for i := range m.Repositories {
		r := &m.Repositories[i]
		root, ok := roots[r.RootID]
		if !ok || r.Head == nil {
			continue
		}
		out[wsJoinPath(root, r.Path)] = *r.Head
	}
	return out
}

func wsFileStatesOf(m, other *WorkspaceManifest) wsFileStates {
	roots := wsRootPaths(m)
	out := wsFileStates{}
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Kind != "file" ||
			wsIsInsideRepository(e.RootID, e.Path, m.Repositories) ||
			wsIsInsideRepository(e.RootID, e.Path, other.Repositories) {
			continue
		}
		root, ok := roots[e.RootID]
		if !ok {
			continue
		}
		var mod uint64
		if e.ModifiedAtUnixSeconds != nil {
			mod = *e.ModifiedAtUnixSeconds
		}
		out[wsJoinPath(root, e.Path)] = [2]uint64{e.Size, mod}
	}
	return out
}

func wsRootPaths(m *WorkspaceManifest) map[string]string {
	out := map[string]string{}
	for _, r := range m.Roots {
		out[r.ID] = r.RelativeHome
	}
	return out
}

func wsFindConflicts(a, b string, analysis *wsRetireAnalysis, baseline *wsBaseline) map[string]bool {
	if baseline == nil {
		return map[string]bool{}
	}
	ours := wsFileStatesOf(&analysis.DeviceManifest, &analysis.SuccessorManifest)
	theirs := wsFileStatesOf(&analysis.SuccessorManifest, &analysis.DeviceManifest)
	return wsConflictsBetween(a, ours, b, theirs, baseline)
}

func wsConflictsBetween(a string, ours wsFileStates, b string, theirs wsFileStates, baseline *wsBaseline) map[string]bool {
	baseA := baseline.Devices[a]
	baseB := baseline.Devices[b]
	baseConflicts := baseline.conflictSet()
	newer := func(left, right [2]uint64) bool {
		return left[1] > right[1]+wsMtimeToleranceSecond
	}
	conflicts := map[string]bool{}
	for p, mine := range ours {
		other, ok := theirs[p]
		if !ok {
			continue
		}
		if mine[0] == other[0] && wsAbsDiffU64(mine[1], other[1]) <= wsMtimeToleranceSecond {
			continue
		}
		prevA, okA := baseA[p]
		prevB, okB := baseB[p]
		changedHere := !okA || prevA != mine
		changedThere := !okB || prevB != other
		var conflict bool
		switch {
		case changedHere && changedThere:
			conflict = true
		case changedHere && !changedThere:
			conflict = newer(other, mine)
		case !changedHere && changedThere:
			conflict = newer(mine, other)
		default:
			_, hasOurSib := ours[wsCarriedSiblingName(p, b)]
			_, hasTheirSib := theirs[wsCarriedSiblingName(p, a)]
			conflict = baseConflicts[p] && hasOurSib && hasTheirSib
		}
		if conflict {
			conflicts[p] = true
		}
	}
	return conflicts
}

func wsNextBaseline(previous *wsBaseline, a, b string, analysis *wsRetireAnalysis, roots []string, conflicts map[string]bool) wsBaseline {
	synced := make([]string, len(roots))
	for i, r := range roots {
		synced[i] = strings.TrimRight(strings.TrimPrefix(r, "~/"), "/")
	}
	inside := func(p string) bool {
		for _, r := range synced {
			if strings.HasPrefix(p, r+"/") {
				return true
			}
		}
		return false
	}
	next := wsBaseline{
		SchemaVersion:        wsBaselineSchema,
		UpdatedAtUnixSeconds: wsObservedAtUnixSeconds(),
		Devices:              map[string]wsFileStates{},
	}
	keptConflicts := map[string]bool{}
	if previous != nil {
		for dev, states := range previous.Devices {
			copied := wsFileStates{}
			for k, v := range states {
				copied[k] = v
			}
			next.Devices[dev] = copied
		}
		for _, c := range previous.Conflicts {
			if !inside(c) {
				keptConflicts[c] = true
			}
		}
	}
	for _, pair := range []struct {
		dev    string
		states wsFileStates
	}{
		{a, wsFileStatesOf(&analysis.DeviceManifest, &analysis.SuccessorManifest)},
		{b, wsFileStatesOf(&analysis.SuccessorManifest, &analysis.DeviceManifest)},
	} {
		entry := next.Devices[pair.dev]
		if entry == nil {
			entry = wsFileStates{}
			next.Devices[pair.dev] = entry
		}
		for p := range entry {
			if inside(p) {
				delete(entry, p)
			}
		}
		for p, st := range pair.states {
			entry[p] = st
		}
	}
	for c := range conflicts {
		keptConflicts[c] = true
	}
	next.Conflicts = wsSortedMapKeys(keptConflicts)
	if next.Conflicts == nil {
		next.Conflicts = []string{}
	}
	return next
}

func wsBaselinePath(a, b string) string {
	first, second := a, b
	if b < a {
		first, second = b, a
	}
	return filepath.Join(wsStateDir(), "sync", fmt.Sprintf("%s--%s.json", first, second))
}

func wsLoadBaseline(path string) (*wsBaseline, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read sync baseline %s: %w", path, err)
	}
	var b wsBaseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("parse sync baseline %s: %w", path, err)
	}
	if b.SchemaVersion != wsBaselineSchema {
		return nil, fmt.Errorf("unsupported sync baseline schema %s in %s", b.SchemaVersion, path)
	}
	if b.Devices == nil || b.Conflicts == nil {
		return nil, fmt.Errorf("missing devices or conflicts in sync baseline %s", path)
	}
	for _, states := range b.Devices {
		if states == nil {
			return nil, fmt.Errorf("missing device file states in sync baseline %s", path)
		}
	}
	return &b, nil
}

func wsSaveSyncReport(report *SyncReport) error {
	op := ""
	if len(report.Directions) > 0 {
		op = report.Directions[0].Operation
	}
	path := filepath.Join(wsStateDir(), "sync", "runs", op+".json")
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return wsWritePrivateFile(path, raw)
}

func wsSharedRootsFetch(config, a, b string, skip []string) (wsSharedRoots, error) {
	script := fmt.Sprintf(
		"cd \"$HOME/%s\" 2>/dev/null || exit 0; for entry in */; do entry=\"${entry%%/}\"; if [ -d \"$entry\" ] && [ ! -L \"$entry\" ]; then printf '%%s\\n' \"$entry\"; fi; done",
		wsSharedParent,
	)
	list := func(device string) (map[string]bool, error) {
		local, err := wsIsLocalDevice(config, device)
		if err != nil {
			return nil, err
		}
		out, err := wsRunDeviceScript(config, device, local, script, wsSharedListingLimit, wsSharedListingTimout)
		if err != nil {
			return nil, err
		}
		set := map[string]bool{}
		for _, line := range strings.Split(out, "\n") {
			if line != "" && line != "*" && !strings.HasPrefix(line, ".") {
				set[line] = true
			}
		}
		return set, nil
	}
	first, err := list(a)
	if err != nil {
		return wsSharedRoots{}, err
	}
	second, err := list(b)
	if err != nil {
		return wsSharedRoots{}, err
	}
	return wsSharedFromListings(a, first, b, second, skip), nil
}

func wsSharedFromListings(a string, first map[string]bool, b string, second map[string]bool, skip []string) wsSharedRoots {
	skipped := func(name string) bool {
		p := fmt.Sprintf("~/%s/%s", wsSharedParent, name)
		suf := fmt.Sprintf("/%s/%s", wsSharedParent, name)
		for _, s := range skip {
			if s == p || strings.HasSuffix(s, suf) {
				return true
			}
		}
		return false
	}
	var shared []string
	for _, name := range wsSortedMapKeys(first) {
		if second[name] && !skipped(name) {
			shared = append(shared, fmt.Sprintf("~/%s/%s", wsSharedParent, name))
		}
	}
	notes := []string{
		fmt.Sprintf("synced folders are the %d under ~/%s that both devices have; name others with --root or roots in sync.toml", len(shared), wsSharedParent),
	}
	for _, side := range []struct {
		dev    string
		mine   map[string]bool
		theirs map[string]bool
	}{
		{a, first, second},
		{b, second, first},
	} {
		var only []string
		for _, name := range wsSortedMapKeys(side.mine) {
			if !side.theirs[name] && !skipped(name) {
				only = append(only, fmt.Sprintf("~/%s/%s", wsSharedParent, name))
			}
		}
		if len(only) > 0 {
			notes = append(notes, fmt.Sprintf("only on %s, not synced: %s", side.dev, strings.Join(only, ", ")))
		}
	}
	return wsSharedRoots{Roots: shared, Notes: notes}
}

func wsPairSettingsLoad(a, b string) (string, *wsPairSettings, error) {
	path, err := syncSettingsPath()
	if err != nil {
		return "", nil, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return path, nil, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("read %s: %w", path, err)
	}
	pair, err := wsParseSyncPairSettings(string(raw), a, b, path)
	if err != nil {
		return "", nil, err
	}
	return path, pair, nil
}

func wsParseSyncPairSettings(text, a, b, path string) (*wsPairSettings, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var cfg struct {
		Pair []struct {
			Devices []string `toml:"devices"`
			Roots   []string `toml:"roots"`
			Skip    []string `toml:"skip"`
		} `toml:"pair"`
	}
	unknown, err := toml.Decode(doc, &cfg)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("parse %s: unknown field %s", path, unknown[0])
	}
	for _, p := range cfg.Pair {
		if len(p.Devices) != 2 {
			return nil, fmt.Errorf("parse %s: pair.devices must list two devices", path)
		}
		if (p.Devices[0] == a && p.Devices[1] == b) || (p.Devices[0] == b && p.Devices[1] == a) {
			return &wsPairSettings{
				Devices: [2]string{p.Devices[0], p.Devices[1]},
				Roots:   slices.Clone(p.Roots),
				Skip:    slices.Clone(p.Skip),
			}, nil
		}
	}
	return nil, nil
}

var wsLocalFleetDeviceFunc = wsLocalFleetDeviceDefault

func wsLocalFleetDevice(config string) (string, error) {
	return wsLocalFleetDeviceFunc(config)
}

func wsLocalFleetDeviceDefault(config string) (string, error) {
	if env := os.Getenv(wsLocalDeviceEnv); env != "" {
		return env, nil
	}
	if _, machines, err := loadMachinesFrom(config); err == nil {
		for _, m := range machines {
			if m.Kind != "device" {
				continue
			}
			if ok, err := wsIsLocalDevice(config, m.ID); err == nil && ok {
				return m.ID, nil
			}
		}
	}
	return "", fmt.Errorf("this device is not in the fleet inventory under its host name; name both devices (`lmice workspace sync A B`) or set %s", wsLocalDeviceEnv)
}

// --- Workspace Switch ---

// SwitchOptions configures `lmice workspace switch`.
type SwitchOptions struct {
	Config  string
	To      string
	From    string
	Roots   []string
	Execute bool
}

// SwitchItem is one repository moved or kept on switch.
type SwitchItem struct {
	Location string `json:"location"`
	Detail   string `json:"detail"`
}

// SwitchReport is the JSON output of `lmice workspace switch`.
type SwitchReport struct {
	SchemaVersion         string       `json:"schema_version"`
	From                  string       `json:"from"`
	To                    string       `json:"to"`
	Executed              bool         `json:"executed"`
	ObservedAtUnixSeconds uint64       `json:"observed_at_unix_seconds"`
	Sync                  SyncReport   `json:"sync"`
	Moved                 []SwitchItem `json:"moved"`
	Stays                 []SwitchItem `json:"stays"`
	UnchangedOnBoth       uint64       `json:"unchanged_on_both"`
	ContinueWith          []string     `json:"continue_with"`
}

func wsSwitchWorkspace(opts SwitchOptions) (SwitchReport, error) {
	from := opts.From
	if from == "" {
		var err error
		from, err = wsLocalFleetDevice(opts.Config)
		if err != nil {
			return SwitchReport{}, err
		}
	}
	if err := wsValidateDeviceName(from); err != nil {
		return SwitchReport{}, err
	}
	if err := wsValidateDeviceName(opts.To); err != nil {
		return SwitchReport{}, err
	}
	if from == opts.To {
		return SwitchReport{}, errors.New("switch needs two different devices")
	}

	syncReport, err := wsSyncWorkspaces(SyncOptions{
		Config:   opts.Config,
		First:    from,
		Second:   opts.To,
		Roots:    opts.Roots,
		CarryWip: true,
		CodeOnly: false,
		Execute:  opts.Execute,
	})
	if err != nil {
		return SwitchReport{}, err
	}

	analysis, err := wsAnalyzeRetire(RetireOptions{
		Config:    opts.Config,
		Device:    from,
		Successor: opts.To,
		Roots:     syncReport.Roots,
		Details:   false,
		Services:  false,
	})
	if err != nil {
		return SwitchReport{}, err
	}

	targetRepos := map[string]*GitRepository{}
	for i := range analysis.SuccessorManifest.Repositories {
		r := &analysis.SuccessorManifest.Repositories[i]
		targetRepos[wsHomeRelativeRepo(&analysis.SuccessorManifest, r)] = r
	}

	stamp := wsObservedAtUnixSeconds()
	moving := map[string]bool{}
	if len(syncReport.Directions) > 0 {
		for _, step := range syncReport.Directions[0].Steps {
			if step.Action == "carry-git-work" &&
				strings.HasPrefix(step.Detail, "uncommitted work") &&
				step.Status != "failed" {
				moving[step.Location] = true
			}
		}
	}

	moved := []SwitchItem{}
	stays := []SwitchItem{}
	var unchangedOnBoth uint64

	for i := range analysis.DeviceManifest.Repositories {
		repo := &analysis.DeviceManifest.Repositories[i]
		changes := max(repo.ChangedEntries, repo.UntrackedEntries)
		if !repo.Dirty || changes == 0 {
			continue
		}
		loc := wsHomeRelativeRepo(&analysis.DeviceManifest, repo)
		counterpart := targetRepos[loc]
		carried := wsDirtyTreeCarried(repo, counterpart)
		if !moving["~/"+loc] {
			if carried {
				unchangedOnBoth++
			}
			continue
		}
		if !opts.Execute {
			moved = append(moved, SwitchItem{
				Location: "~/" + loc,
				Detail:   fmt.Sprintf("%d uncommitted change(s) move to %s; %s's copy will be saved under refs/lmice/switched/", changes, opts.To, from),
			})
			continue
		}
		if !carried {
			stays = append(stays, SwitchItem{
				Location: "~/" + loc,
				Detail:   fmt.Sprintf("%d uncommitted change(s) stay on %s: %s's checkout was dirty or on another commit, so they reached it as a carry/%s/ branch", changes, from, opts.To, from),
			})
			continue
		}
		message := fmt.Sprintf("lmice switch to %s %d", opts.To, stamp)
		saved := fmt.Sprintf("refs/lmice/switched/%s-%d", opts.To, stamp)
		aside, err := wsBridgeShell(wsCarryAsideCap, from, []string{"--as", saved, "--message", message})
		if err != nil {
			return SwitchReport{}, err
		}
		script := fmt.Sprintf("set -eu\ncd \"$HOME\"/%s\n%s", shellQuote(loc), aside)
		ok, out, runErr := wsRunCarryScript(opts.Config, from, script)
		var detail string
		switch {
		case runErr != nil:
			detail = fmt.Sprintf("could not stash on %s: %v", from, runErr)
		case ok:
			detail = fmt.Sprintf("%d change(s) continue on %s; %s's copy is saved as %s (git stash apply %s)", changes, opts.To, from, saved, saved)
		default:
			detail = fmt.Sprintf("could not stash on %s: %s", from, strings.TrimSpace(out))
		}
		moved = append(moved, SwitchItem{
			Location: "~/" + loc,
			Detail:   detail,
		})
	}

	target, err := wsFleetDeviceTarget(opts.Config, opts.To)
	if err != nil {
		return SwitchReport{}, err
	}
	home := os.Getenv("HOME")
	resume := "tmux new -A -s work"
	phone := "tmux new -A -s work"
	if slotTool, ok := bridgeFor(componentsDir(), openSlot, disabledIntegrations(home)); ok {
		check := fmt.Sprintf("test -x \"$HOME/.local/bin/%s\" || command -v %s >/dev/null", slotTool.Command, slotTool.Command)
		if found, _, err := wsRunCarryScript(opts.Config, opts.To, check); err == nil && found {
			resume = fmt.Sprintf("~/.local/bin/%s %s a", slotTool.Command, strings.Join(slotTool.Words, " "))
			phone = fmt.Sprintf("%s %s a", slotTool.Command, strings.Join(slotTool.Words, " "))
			if listTool, ok2 := bridgeFor(componentsDir(), "terminal.slots", disabledIntegrations(home)); ok2 && listTool.ID == slotTool.ID {
				phone = fmt.Sprintf("%s %s", slotTool.Command, strings.Join(listTool.Words, " "))
			}
		}
	}
	continueWith := []string{
		fmt.Sprintf("lmice open        (same as: ssh -t %s '%s')", target, resume),
		fmt.Sprintf("from a phone: an SSH app over Tailscale to %s, then `%s`", target, phone),
		fmt.Sprintf("back again later, on %s: lmice back", from),
	}
	return SwitchReport{
		SchemaVersion:         wsSwitchSchema,
		From:                  from,
		To:                    opts.To,
		Executed:              opts.Execute,
		ObservedAtUnixSeconds: stamp,
		Sync:                  syncReport,
		Moved:                 moved,
		Stays:                 stays,
		UnchangedOnBoth:       unchangedOnBoth,
		ContinueWith:          continueWith,
	}, nil
}
