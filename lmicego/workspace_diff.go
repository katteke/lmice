package main

// Location diff: what differs between two devices' copies of one place
// (repository or folder). Read-only on both devices; patches bound to 200 KB
// and never include files that look like secrets or local databases.

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	wsLocationDiffSchema = "linuxmice.workspace.location-diff.v1"
	wsPatchLimit         = 200 * 1024
	wsMaxDiffCommits     = 500
	wsMaxDirtyFiles      = 2000
	wsMaxStashes         = 200
	wsMaxListedFiles     = 500
	wsSideOutputLimit    = 4 * 1024 * 1024
	wsSideTimeout        = 120 * time.Second
	wsSectionMark        = "@@lmice-diff "
)

var wsWithheldNames = []string{
	".env*",
	"*.db",
	"*.sqlite",
	"*.sqlite3",
	"*.pem",
	"*.key",
	"*.p12",
	"*.jks",
	"*.keystore",
	"*.private.*",
	"pb_data",
	"secrets",
	".secrets",
	"credentials.json",
}

// LocationDiffOptions configures `lmice workspace diff`.
type LocationDiffOptions struct {
	Config   string
	Location string
	Between  []string
	Patch    bool
	Roots    []string
}

// LocationDiff is the JSON output of `lmice workspace diff`.
type LocationDiff struct {
	SchemaVersion         string                `json:"schema_version"`
	ObservedAtUnixSeconds uint64                `json:"observed_at_unix_seconds"`
	Location              string                `json:"location"`
	Kind                  string                `json:"kind"`
	Devices               []string              `json:"devices"`
	Relation              DiffRelation          `json:"relation"`
	Repository            *RepositoryComparison `json:"repository"`
	Folder                *FolderComparison     `json:"folder"`
}

// DiffRelation summarizes how two copies relate.
type DiffRelation struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// RepositoryComparison holds repository-level diff details.
type RepositoryComparison struct {
	Identity     *string          `json:"identity"`
	CommitsBasis string           `json:"commits_basis"`
	Sides        []RepositorySide `json:"sides"`
}

// RepositorySide is one device's checkout state in a LocationDiff.
type RepositorySide struct {
	Device               string       `json:"device"`
	Present              bool         `json:"present"`
	Path                 *string      `json:"path"`
	Remote               *string      `json:"remote"`
	Branch               *string      `json:"branch"`
	Head                 *string      `json:"head"`
	Upstream             *string      `json:"upstream"`
	UpstreamAhead        uint64       `json:"upstream_ahead"`
	UpstreamBehind       uint64       `json:"upstream_behind"`
	DirtyEntries         uint64       `json:"dirty_entries"`
	UntrackedEntries     uint64       `json:"untracked_entries"`
	StashEntries         uint64       `json:"stash_entries"`
	LocalOnlyCommits     uint64       `json:"local_only_commits"`
	HoldsOtherHead       *bool        `json:"holds_other_head"`
	CommitsOnlyHereCount *uint64      `json:"commits_only_here_count"`
	CommitsOnlyHere      []CommitLine `json:"commits_only_here"`
	CommitsTruncated     bool         `json:"commits_truncated"`
	DirtyFiles           []DirtyFile  `json:"dirty_files"`
	DirtyFilesTruncated  bool         `json:"dirty_files_truncated"`
	Stashes              []string     `json:"stashes"`
	Patch                *string      `json:"patch"`
	PatchTruncated       bool         `json:"patch_truncated"`
	PatchWithheld        []string     `json:"patch_withheld"`
	ProbeError           *string      `json:"probe_error"`
}

// CommitLine is one commit id and subject in RepositorySide.
type CommitLine struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
}

// DirtyFile is one uncommitted file line from git status --porcelain.
type DirtyFile struct {
	Status string `json:"status"`
	Path   string `json:"path"`
}

// FolderComparison holds folder-level diff details.
type FolderComparison struct {
	Sides              []FolderSideFiles `json:"sides"`
	IdenticalCount     uint64            `json:"identical_count"`
	DifferingCount     uint64            `json:"differing_count"`
	Differing          []DifferingFile   `json:"differing"`
	DifferingTruncated bool              `json:"differing_truncated"`
}

// FolderSideFiles is one device's folder stats and exclusive files.
type FolderSideFiles struct {
	Device                    string     `json:"device"`
	Present                   bool       `json:"present"`
	Files                     uint64     `json:"files"`
	Bytes                     uint64     `json:"bytes"`
	NewestModifiedUnixSeconds *uint64    `json:"newest_modified_unix_seconds"`
	Repositories              []string   `json:"repositories"`
	OnlyHereCount             uint64     `json:"only_here_count"`
	OnlyHere                  []FileCopy `json:"only_here"`
	OnlyHereTruncated         bool       `json:"only_here_truncated"`
	NewerHereCount            uint64     `json:"newer_here_count"`
}

// FileCopy is one file copy's metadata.
type FileCopy struct {
	Path                string  `json:"path"`
	Size                uint64  `json:"size"`
	ModifiedUnixSeconds *uint64 `json:"modified_unix_seconds"`
}

// DifferingFile is a file present on both sides with different metadata.
type DifferingFile struct {
	Path    string     `json:"path"`
	Copies  []FileCopy `json:"copies"`
	NewerOn *string    `json:"newer_on"`
}

func wsLocationDiff(opts LocationDiffOptions) (LocationDiff, error) {
	if len(opts.Between) != 2 {
		return LocationDiff{}, errors.New("--between takes exactly two devices")
	}
	first, second := opts.Between[0], opts.Between[1]
	if err := wsValidateDeviceName(first); err != nil {
		return LocationDiff{}, err
	}
	if err := wsValidateDeviceName(second); err != nil {
		return LocationDiff{}, err
	}
	if first == second {
		return LocationDiff{}, errors.New("--between needs two different devices")
	}
	devices := make([]wsDeviceTarget, 2)
	for i, d := range []string{first, second} {
		local, err := wsIsLocalDevice(opts.Config, d)
		if err != nil {
			return LocationDiff{}, err
		}
		devices[i] = wsDeviceTarget{Device: d, Local: local}
	}

	home := os.Getenv("HOME")
	location := strings.TrimSpace(opts.Location)
	if strings.HasPrefix(location, "~/") || strings.HasPrefix(location, "/") {
		rel, ok := wsHomeRelative(location, home)
		if !ok {
			return LocationDiff{}, errors.New("the location must be inside the home directory (~/...)")
		}
		roots := []string{"~/" + rel}
		collected := wsCollectDevices(opts.Config, devices, roots)
		manifests, err := wsRequireManifests(collected)
		if err != nil {
			return LocationDiff{}, err
		}
		anyPresent := false
		for _, m := range manifests {
			if wsRootPresent(m) {
				anyPresent = true
				break
			}
		}
		if !anyPresent {
			return LocationDiff{}, fmt.Errorf("~/%s exists on neither %s nor %s", rel, first, second)
		}
		type sidePair struct {
			manifest *WorkspaceManifest
			repo     *GitRepository
		}
		sides := make([]sidePair, len(manifests))
		anyRepo := false
		for i, m := range manifests {
			var found *GitRepository
			for j := range m.Repositories {
				if m.Repositories[j].Path == "" {
					found = &m.Repositories[j]
					anyRepo = true
					break
				}
			}
			sides[i] = sidePair{manifest: m, repo: found}
		}
		if anyRepo {
			pairs := make([]wsRepoSidePair, len(sides))
			for i, s := range sides {
				pairs[i] = wsRepoSidePair{manifest: s.manifest, repo: s.repo}
			}
			return wsCompareRepository(&opts, collected, "~/"+rel, pairs)
		}
		folder := wsCompareFolderDiff(manifests)
		return LocationDiff{
			SchemaVersion:         wsLocationDiffSchema,
			ObservedAtUnixSeconds: wsObservedAtUnixSeconds(),
			Location:              "~/" + rel,
			Kind:                  "folder",
			Devices:               []string{first, second},
			Relation:              wsFolderDiffRelation(&folder),
			Folder:                &folder,
		}, nil
	}

	roots, err := wsMapRoots(opts.Roots)
	if err != nil {
		return LocationDiff{}, err
	}
	collected := wsCollectDevices(opts.Config, devices, roots)
	manifests, err := wsRequireManifests(collected)
	if err != nil {
		return LocationDiff{}, err
	}
	groups := wsGroupRepositories(manifests)
	wanted := strings.ToLower(location)
	var matches []wsGroupRefs
	for _, g := range groups {
		matched := strings.EqualFold(g.Name, location)
		if !matched && g.Identity != nil {
			id := *g.Identity
			last := id
			if idx := strings.LastIndexByte(id, '/'); idx >= 0 {
				last = id[idx+1:]
			}
			matched = id == wanted || last == wanted
		}
		if !matched {
			for _, c := range g.Checkouts {
				p := wsHomeRelativePath(c.Manifest, c.Repository.RootID, c.Repository.Path)
				last := p
				if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
					last = p[idx+1:]
				}
				if strings.ToLower(last) == wanted {
					matched = true
					break
				}
			}
		}
		if matched {
			matches = append(matches, g)
		}
	}
	if len(matches) == 0 {
		return LocationDiff{}, fmt.Errorf("no repository named %q on %s or %s under %s; pass a path (~/...) instead",
			location, first, second, strings.Join(roots, ", "))
	}
	if len(matches) > 1 {
		var choices []string
		for _, g := range matches {
			c := g.Checkouts[0]
			choices = append(choices, c.Manifest.Device+":~/"+wsHomeRelativePath(c.Manifest, c.Repository.RootID, c.Repository.Path))
		}
		return LocationDiff{}, fmt.Errorf("%q matches %d repositories; pass one of: %s", location, len(matches), strings.Join(choices, ", "))
	}
	group := matches[0]
	pairs := make([]wsRepoSidePair, len(manifests))
	for i, m := range manifests {
		var found *GitRepository
		for _, c := range group.Checkouts {
			if c.Manifest.Device == m.Device {
				found = c.Repository
				break
			}
		}
		pairs[i] = wsRepoSidePair{manifest: m, repo: found}
	}
	return wsCompareRepository(&opts, collected, group.Name, pairs)
}

func wsRequireManifests(collected []wsDeviceManifest) ([]*WorkspaceManifest, error) {
	out := make([]*WorkspaceManifest, len(collected))
	for i := range collected {
		if collected[i].Manifest == nil {
			return nil, fmt.Errorf("%s is %s: %s", collected[i].Status.Device, collected[i].Status.Status, collected[i].Status.Detail)
		}
		out[i] = collected[i].Manifest
	}
	return out, nil
}

func wsRootPresent(m *WorkspaceManifest) bool {
	for _, r := range m.Roots {
		if r.Present {
			return true
		}
	}
	return false
}

type wsRepoSidePair struct {
	manifest *WorkspaceManifest
	repo     *GitRepository
}

type wsSideRequest struct {
	Directory string
	Head      *string
	Upstream  *string
	Patch     bool
}

type wsSideOutput struct {
	HoldsOther    bool
	HasCounts     bool
	CountOther    uint64
	CountHere     uint64
	OnlyHere      []CommitLine
	OnlyOther     []CommitLine
	AncestryError *string
	Unpushed      []CommitLine
	DirtyFiles    []DirtyFile
	Stashes       []string
	Patch         string
}

func wsCompareRepository(opts *LocationDiffOptions, collected []wsDeviceManifest, location string, sides []wsRepoSidePair) (LocationDiff, error) {
	heads := make([]*string, len(sides))
	for i, s := range sides {
		if s.repo != nil {
			heads[i] = s.repo.Head
		}
	}
	type sideRes struct {
		present bool
		parsed  wsSideOutput
		err     string
	}
	outputs := make([]sideRes, len(sides))
	var wg sync.WaitGroup
	for i, s := range sides {
		if s.repo == nil {
			continue
		}
		other := heads[1-i]
		local := false
		for _, d := range collected {
			if d.Status.Device == s.manifest.Device && d.Status.Local {
				local = true
				break
			}
		}
		wg.Add(1)
		go func(idx int, sp wsRepoSidePair, otherHead *string, isLocal bool) {
			defer wg.Done()
			dir := wsRepoDirectory(sp.manifest, sp.repo)
			script := wsSideScript(wsSideRequest{
				Directory: dir,
				Head:      sp.repo.Head,
				Upstream:  sp.repo.Upstream,
				Patch:     opts.Patch,
			})
			out, err := wsRunDeviceScript(opts.Config, sp.manifest.Device, isLocal, script, wsSideOutputLimit, wsSideTimeout)
			if err != nil {
				outputs[idx] = sideRes{present: true, err: err.Error()}
				return
			}
			parsed := wsParseSide(out)
			wsRelateHeads(opts.Config, sp.manifest.Device, isLocal, dir, sp.repo.Head, otherHead, &parsed)
			outputs[idx] = sideRes{present: true, parsed: parsed}
		}(i, s, other, local)
	}
	wg.Wait()

	report := make([]RepositorySide, len(sides))
	for i, s := range sides {
		side := RepositorySide{
			Device:          s.manifest.Device,
			Present:         s.repo != nil,
			CommitsOnlyHere: []CommitLine{},
			DirtyFiles:      []DirtyFile{},
			Stashes:         []string{},
			PatchWithheld:   []string{},
		}
		if s.repo == nil {
			report[i] = side
			continue
		}
		p := "~/" + wsHomeRelativePath(s.manifest, s.repo.RootID, s.repo.Path)
		side.Path = &p
		side.Remote = s.repo.Remote
		side.Branch = s.repo.Branch
		side.Head = s.repo.Head
		side.Upstream = s.repo.Upstream
		side.UpstreamAhead = s.repo.Ahead
		side.UpstreamBehind = s.repo.Behind
		side.DirtyEntries = s.repo.ChangedEntries
		side.UntrackedEntries = s.repo.UntrackedEntries
		side.StashEntries = s.repo.StashEntries
		side.LocalOnlyCommits = s.repo.LocalOnlyCommits

		res := outputs[i]
		if res.present {
			if res.err != "" {
				e := res.err
				side.ProbeError = &e
			} else {
				holds := res.parsed.HoldsOther
				side.HoldsOtherHead = &holds
				side.ProbeError = res.parsed.AncestryError
				side.DirtyFiles = slices.Clone(res.parsed.DirtyFiles)
				if side.DirtyFiles == nil {
					side.DirtyFiles = []DirtyFile{}
				}
				side.DirtyFilesTruncated = len(side.DirtyFiles) >= wsMaxDirtyFiles
				side.Stashes = slices.Clone(res.parsed.Stashes)
				if side.Stashes == nil {
					side.Stashes = []string{}
				}
				for _, f := range side.DirtyFiles {
					if wsIsWithheld(f.Path) {
						side.PatchWithheld = append(side.PatchWithheld, f.Path)
					}
				}
				if opts.Patch {
					patch, truncated, withheld := wsBoundPatch(res.parsed.Patch)
					side.Patch = &patch
					side.PatchTruncated = truncated
					for _, w := range withheld {
						if !slices.Contains(side.PatchWithheld, w) {
							side.PatchWithheld = append(side.PatchWithheld, w)
						}
					}
				}
			}
		}
		report[i] = side
	}

	sameHead := heads[0] != nil && heads[1] != nil && *heads[0] == *heads[1]
	witnessIdx := -1
	for i := 0; i < 2; i++ {
		if outputs[i].present && outputs[i].err == "" && outputs[i].parsed.HoldsOther {
			witnessIdx = i
			break
		}
	}
	var basis string
	switch {
	case sameHead:
		basis = "none"
	case witnessIdx >= 0:
		w := outputs[witnessIdx].parsed
		mine, theirs := witnessIdx, 1-witnessIdx
		var countMine, countTheirs *uint64
		if w.HasCounts {
			cm, ct := w.CountHere, w.CountOther
			countMine, countTheirs = &cm, &ct
		}
		wsAssignCommits(&report[mine], w.OnlyHere, countMine)
		wsAssignCommits(&report[theirs], w.OnlyOther, countTheirs)
		basis = "ancestry"
	default:
		for i := range report {
			if outputs[i].present && outputs[i].err == "" {
				wsAssignCommits(&report[i], outputs[i].parsed.Unpushed, nil)
			}
		}
		basis = "upstream"
	}

	var identity *string
	for _, s := range sides {
		if s.repo != nil && s.repo.Remote != nil {
			if id, ok := wsRemoteIdentity(*s.repo.Remote); ok {
				idCopy := id
				identity = &idCopy
				break
			}
		}
	}
	relation := wsRepositoryRelation(report, basis)
	devNames := make([]string, len(report))
	for i, s := range report {
		devNames[i] = s.Device
	}
	return LocationDiff{
		SchemaVersion:         wsLocationDiffSchema,
		ObservedAtUnixSeconds: wsObservedAtUnixSeconds(),
		Location:              location,
		Kind:                  "repository",
		Devices:               devNames,
		Relation:              relation,
		Repository: &RepositoryComparison{
			Identity:     identity,
			CommitsBasis: basis,
			Sides:        report,
		},
	}, nil
}

func wsAssignCommits(side *RepositorySide, commits []CommitLine, count *uint64) {
	if commits == nil {
		commits = []CommitLine{}
	}
	side.CommitsOnlyHere = slices.Clone(commits)
	side.CommitsTruncated = len(commits) >= wsMaxDiffCommits
	if count != nil {
		v := *count
		side.CommitsOnlyHereCount = &v
	} else if !side.CommitsTruncated {
		v := uint64(len(commits))
		side.CommitsOnlyHereCount = &v
	}
}

func wsRepositoryRelation(sides []RepositorySide, basis string) DiffRelation {
	var dirty []string
	for _, s := range sides {
		if s.DirtyEntries > 0 {
			dirty = append(dirty, s.Device)
		}
	}
	dirtyNote := ""
	if len(dirty) > 0 {
		dirtyNote = "; uncommitted work on " + strings.Join(dirty, ", ")
	}
	if len(sides) == 2 {
		if sides[0].Present && !sides[1].Present {
			return DiffRelation{Code: "only-on", Detail: fmt.Sprintf("only on %s%s", sides[0].Device, dirtyNote)}
		}
		if sides[1].Present && !sides[0].Present {
			return DiffRelation{Code: "only-on", Detail: fmt.Sprintf("only on %s%s", sides[1].Device, dirtyNote)}
		}
	}
	if len(sides) != 2 {
		return DiffRelation{Code: "unknown", Detail: "two sides are required"}
	}
	first, second := &sides[0], &sides[1]
	if first.Head == nil || second.Head == nil {
		return DiffRelation{Code: "unknown", Detail: fmt.Sprintf("a checkout has no commits yet%s", dirtyNote)}
	}
	if *first.Head == *second.Head {
		if len(dirty) == 0 {
			return DiffRelation{Code: "same", Detail: "same commit, clean on both"}
		}
		return DiffRelation{Code: "dirty", Detail: fmt.Sprintf("same commit%s", dirtyNote)}
	}
	if basis != "ancestry" {
		return DiffRelation{
			Code:   "unknown",
			Detail: fmt.Sprintf("different commits and neither device holds the other's, so ancestry is unknown; listing each side's commits missing from its upstream%s", dirtyNote),
		}
	}
	countOf := func(s *RepositorySide) uint64 {
		if s.CommitsOnlyHereCount != nil {
			return *s.CommitsOnlyHereCount
		}
		return uint64(len(s.CommitsOnlyHere))
	}
	commitsWord := func(n uint64) string {
		if n == 1 {
			return "1 commit"
		}
		return fmt.Sprintf("%d commits", n)
	}
	mine, theirs := countOf(first), countOf(second)
	switch {
	case mine == 0:
		return DiffRelation{
			Code:   "behind",
			Detail: fmt.Sprintf("%s is behind %s by %s%s", first.Device, second.Device, commitsWord(theirs), dirtyNote),
		}
	case theirs == 0:
		return DiffRelation{
			Code:   "behind",
			Detail: fmt.Sprintf("%s is behind %s by %s%s", second.Device, first.Device, commitsWord(mine), dirtyNote),
		}
	default:
		return DiffRelation{
			Code:   "diverged",
			Detail: fmt.Sprintf("diverged: %s only on %s, %s only on %s%s", commitsWord(mine), first.Device, commitsWord(theirs), second.Device, dirtyNote),
		}
	}
}

func wsRelateHeads(config, device string, local bool, dir string, head, other *string, parsed *wsSideOutput) {
	if head == nil || other == nil || !wsIsObjectID(*head) || !wsIsObjectID(*other) {
		return
	}
	q := []wsRelateQuestion{{Path: dir, A: *head, B: *other}}
	answers, err := wsRelate(config, device, local, q, wsMaxDiffCommits)
	if err != nil {
		msg := err.Error()
		parsed.AncestryError = &msg
		return
	}
	if len(answers) == 0 || !answers[0].holdsBoth() {
		return
	}
	ans := answers[0]
	toLines := func(cs []wsRelateCommit) []CommitLine {
		var out []CommitLine
		for _, c := range cs {
			if wsIsObjectID(c.ID) {
				out = append(out, CommitLine{ID: c.ID, Subject: c.Subject})
			}
		}
		return out
	}
	parsed.HoldsOther = true
	parsed.HasCounts = true
	parsed.CountOther = ans.Behind
	parsed.CountHere = ans.Ahead
	parsed.OnlyHere = toLines(ans.OnlyA)
	parsed.OnlyOther = toLines(ans.OnlyB)
}

func wsSideScript(req wsSideRequest) string {
	var head string
	if req.Head != nil && wsIsObjectID(*req.Head) {
		head = *req.Head
	}
	var b strings.Builder
	fmt.Fprintf(&b,
		"set +e\nexport GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0\n"+
			"g() { git --no-pager -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.quotepath=false -c color.ui=false \"$@\"; }\n"+
			"m() { echo \"%s$1\"; }\n"+
			"cd %s || exit 0\n",
		wsSectionMark, shellQuote(req.Directory),
	)
	logCmd := fmt.Sprintf("g log --no-decorate --format='%%H %%s' -n %d", wsMaxDiffCommits)
	if head != "" {
		upstream := ""
		if req.Upstream != nil && !strings.HasPrefix(*req.Upstream, "-") && !strings.Contains(*req.Upstream, "..") {
			upstream = *req.Upstream
		}
		if upstream != "" {
			fmt.Fprintf(&b, "m unpushed; %s '%s' --not %s --\n", logCmd, head, shellQuote(upstream))
		} else {
			fmt.Fprintf(&b, "m unpushed; %s '%s' --not --remotes --\n", logCmd, head)
		}
	}
	fmt.Fprintf(&b,
		"m status; g status --porcelain=v1 --untracked-files=all | head -n %d\n"+
			"m stashes; g stash list --format='%%gd %%s' | head -n %d\n",
		wsMaxDirtyFiles, wsMaxStashes,
	)
	if req.Patch {
		var pathspecs, cases []string
		for _, name := range wsWithheldNames {
			pathspecs = append(pathspecs,
				fmt.Sprintf("':(exclude,icase,glob)**/%s'", name),
				fmt.Sprintf("':(exclude,icase,glob)**/%s/**'", name),
			)
			cases = append(cases, fmt.Sprintf("*/%s", name), fmt.Sprintf("*/%s/*", name))
		}
		fmt.Fprintf(&b,
			"m patch\n"+
				"{ g diff --no-ext-diff --no-textconv HEAD -- . %s; "+
				"g ls-files --others --exclude-standard | while IFS= read -r f; do "+
				"l=$(printf '%%s' \"$f\" | tr 'A-Z' 'a-z'); "+
				"case \"/$l\" in %s) continue;; esac; "+
				"g diff --no-ext-diff --no-textconv --no-index -- /dev/null \"$f\"; done; } 2>/dev/null "+
				"| head -c %d\n",
			strings.Join(pathspecs, " "),
			strings.Join(cases, "|"),
			wsPatchLimit+1,
		)
	}
	b.WriteString("true\n")
	return b.String()
}

func wsParseSide(output string) wsSideOutput {
	var parsed wsSideOutput
	section := ""
	var patch strings.Builder
	for _, line := range wsSplitLinesInclusive(output) {
		if name, ok := strings.CutPrefix(line, wsSectionMark); ok {
			switch strings.TrimSpace(name) {
			case "unpushed", "status", "stashes", "patch":
				section = strings.TrimSpace(name)
			default:
				section = ""
			}
			continue
		}
		text := strings.TrimSuffix(line, "\n")
		switch section {
		case "unpushed":
			id, subj, _ := strings.Cut(text, " ")
			if wsIsObjectID(id) {
				parsed.Unpushed = append(parsed.Unpushed, CommitLine{ID: id, Subject: subj})
			}
		case "status":
			if len(text) > 3 {
				parsed.DirtyFiles = append(parsed.DirtyFiles, DirtyFile{Status: text[:2], Path: text[3:]})
			}
		case "stashes":
			if text != "" {
				parsed.Stashes = append(parsed.Stashes, text)
			}
		case "patch":
			patch.WriteString(line)
		}
	}
	parsed.Patch = patch.String()
	return parsed
}

func wsIsWithheld(p string) bool {
	for _, part := range strings.Split(p, " -> ") {
		clean := strings.Trim(part, "\"")
		for _, seg := range strings.Split(clean, "/") {
			if wsIsNotableIgnoredPath(seg) {
				return true
			}
		}
	}
	return false
}

func wsIsNotableIgnoredPath(p string) bool {
	name := p
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		name = p[idx+1:]
	}
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, ".env") && !strings.HasSuffix(lower, ".example") && !strings.HasSuffix(lower, ".sample") {
		return true
	}
	for _, suf := range []string{".db", ".sqlite", ".sqlite3", ".pem", ".key", ".p12", ".jks", ".keystore"} {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	if strings.Contains(lower, ".private.") {
		return true
	}
	switch lower {
	case "pb_data", "secrets", ".secrets", "credentials.json":
		return true
	}
	return false
}

func wsBoundPatch(patch string) (string, bool, []string) {
	var kept strings.Builder
	var withheld []string
	keep := true
	for _, line := range wsSplitLinesInclusive(patch) {
		if header, ok := strings.CutPrefix(line, "diff --git "); ok {
			trimmed := strings.TrimRight(header, "\r\n ")
			p := trimmed
			if idx := strings.LastIndex(trimmed, " b/"); idx >= 0 {
				p = trimmed[idx+3:]
			}
			keep = !wsIsWithheld(p)
			if !keep {
				withheld = append(withheld, p)
			}
		}
		if keep {
			kept.WriteString(line)
		}
	}
	res := kept.String()
	truncated := len(res) > wsPatchLimit
	if truncated {
		end := wsPatchLimit
		for end > 0 && !utf8.RuneStart(res[end]) {
			end--
		}
		res = res[:end]
	}
	return res, truncated, withheld
}

func wsCompareFolderDiff(manifests []*WorkspaceManifest) FolderComparison {
	comp := FolderComparison{
		Differing: []DifferingFile{},
	}
	files := make([]map[string]FileCopy, len(manifests))
	for i, m := range manifests {
		checkouts := map[string]bool{}
		for j := range m.Repositories {
			checkouts[m.Repositories[j].Path] = true
		}
		inside := func(p string) bool {
			for co := range checkouts {
				if co == "" || p == co || strings.HasPrefix(p, co+"/") {
					return true
				}
			}
			return false
		}
		fm := map[string]FileCopy{}
		for j := range m.Entries {
			e := &m.Entries[j]
			if e.Kind == "directory" || inside(e.Path) {
				continue
			}
			fm[e.Path] = FileCopy{
				Path:                e.Path,
				Size:                e.Size,
				ModifiedUnixSeconds: e.ModifiedAtUnixSeconds,
			}
		}
		files[i] = fm
	}
	comp.Sides = make([]FolderSideFiles, len(manifests))
	for i, m := range manifests {
		var totalBytes uint64
		var newest *uint64
		for _, fc := range files[i] {
			totalBytes += fc.Size
			if fc.ModifiedUnixSeconds != nil {
				if newest == nil || *fc.ModifiedUnixSeconds > *newest {
					v := *fc.ModifiedUnixSeconds
					newest = &v
				}
			}
		}
		repos := make([]string, len(m.Repositories))
		for j := range m.Repositories {
			repos[j] = "~/" + wsHomeRelativePath(m, m.Repositories[j].RootID, m.Repositories[j].Path)
		}
		comp.Sides[i] = FolderSideFiles{
			Device:                    m.Device,
			Present:                   wsRootPresent(m),
			Files:                     uint64(len(files[i])),
			Bytes:                     totalBytes,
			NewestModifiedUnixSeconds: newest,
			Repositories:              repos,
			OnlyHere:                  []FileCopy{},
		}
	}
	pathSet := map[string]bool{}
	for _, fm := range files {
		for p := range fm {
			pathSet[p] = true
		}
	}
	for _, p := range wsSortedMapKeys(pathSet) {
		first, ok0 := files[0][p]
		second, ok1 := files[1][p]
		switch {
		case ok0 && ok1:
			var mine, theirs uint64
			if first.ModifiedUnixSeconds != nil {
				mine = *first.ModifiedUnixSeconds
			}
			if second.ModifiedUnixSeconds != nil {
				theirs = *second.ModifiedUnixSeconds
			}
			if first.Size == second.Size && wsAbsDiffU64(mine, theirs) <= wsMtimeToleranceSecond {
				comp.IdenticalCount++
				continue
			}
			comp.DifferingCount++
			newerIdx := -1
			if mine > theirs+wsMtimeToleranceSecond {
				newerIdx = 0
			} else if theirs > mine+wsMtimeToleranceSecond {
				newerIdx = 1
			}
			var newerOn *string
			if newerIdx >= 0 {
				comp.Sides[newerIdx].NewerHereCount++
				d := comp.Sides[newerIdx].Device
				newerOn = &d
			}
			if len(comp.Differing) < wsMaxListedFiles {
				comp.Differing = append(comp.Differing, DifferingFile{
					Path:    p,
					Copies:  []FileCopy{first, second},
					NewerOn: newerOn,
				})
			} else {
				comp.DifferingTruncated = true
			}
		case ok0 && !ok1:
			comp.Sides[0].OnlyHereCount++
			if len(comp.Sides[0].OnlyHere) < wsMaxListedFiles {
				comp.Sides[0].OnlyHere = append(comp.Sides[0].OnlyHere, first)
			} else {
				comp.Sides[0].OnlyHereTruncated = true
			}
		case !ok0 && ok1:
			comp.Sides[1].OnlyHereCount++
			if len(comp.Sides[1].OnlyHere) < wsMaxListedFiles {
				comp.Sides[1].OnlyHere = append(comp.Sides[1].OnlyHere, second)
			} else {
				comp.Sides[1].OnlyHereTruncated = true
			}
		}
	}
	return comp
}

func wsFolderDiffRelation(folder *FolderComparison) DiffRelation {
	var present []string
	for _, s := range folder.Sides {
		if s.Present {
			present = append(present, s.Device)
		}
	}
	if len(present) == 1 {
		return DiffRelation{Code: "only-on", Detail: "only on " + present[0]}
	}
	var parts []string
	for _, s := range folder.Sides {
		if s.OnlyHereCount > 0 {
			parts = append(parts, fmt.Sprintf("%d only on %s", s.OnlyHereCount, s.Device))
		}
	}
	var newerTotal uint64
	for _, s := range folder.Sides {
		if s.NewerHereCount > 0 {
			parts = append(parts, fmt.Sprintf("%d newer on %s", s.NewerHereCount, s.Device))
			newerTotal += s.NewerHereCount
		}
	}
	unordered := folder.DifferingCount - newerTotal
	if unordered > 0 {
		parts = append(parts, fmt.Sprintf("%d differ at the same time", unordered))
	}
	if len(parts) == 0 {
		return DiffRelation{Code: "same", Detail: fmt.Sprintf("%d files identical", folder.IdenticalCount)}
	}
	return DiffRelation{Code: "differs", Detail: strings.Join(parts, ", ")}
}
