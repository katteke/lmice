package main

// Carry: place everything `retire` reports as existing only on a device onto
// its successor, so the device can be shut down. Never overwrites or deletes
// anything on either device. Without -y, carry only prints the plan.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	wsCarrySchema       = "linuxmice.workspace.carry.v1"
	wsStepTimeout       = 6 * time.Hour
	wsStepOutputLimit   = 1024 * 1024
	wsPathsPerStep      = 1000
	wsPathListDelimiter = "LINUXMICE_CARRY_PATHS"
	wsCarrySendCap      = "git.carry.send"
	wsCarryPlaceCap     = "git.carry.place"
	wsCarryAsideCap     = "git.carry.aside"
)

var wsCarryLitter = []string{
	".DS_Store",
	"._*",
	".localized",
	".Spotlight-V100",
	".fseventsd",
	".Trashes",
	wsPartialDir,
}

var wsCarryRebuildable = []string{
	".cache",
	".dart_tool",
	".gradle",
	".next",
	".pytest_cache",
	".turbo",
	".venv",
	"__pycache__",
	"node_modules",
	"target",
	"venv",
}

var wsUncarriable = []string{
	"endpoint-outdated",
	"git-unreadable",
	"scan-incomplete",
}

// CarryOptions configures `lmice workspace carry`.
type CarryOptions struct {
	Config       string
	Device       string
	Successor    string
	Roots        []string
	Skip         []string
	ReplaceOlder bool
	Execute      bool
}

// CarryReport is the JSON output of `lmice workspace carry`.
type CarryReport struct {
	SchemaVersion         string            `json:"schema_version"`
	Device                string            `json:"device"`
	Successor             string            `json:"successor"`
	Operation             string            `json:"operation"`
	ObservedAtUnixSeconds uint64            `json:"observed_at_unix_seconds"`
	Executed              bool              `json:"executed"`
	BlockersBefore        uint64            `json:"blockers_before"`
	Steps                 []CarryStepReport `json:"steps"`
	NeedsAttention        []string          `json:"needs_attention"`
	ReadyAfter            *bool             `json:"ready_after"`
	BlockersAfter         *uint64           `json:"blockers_after"`
}

// CarryStepReport is one step in CarryReport and SyncDirection.
type CarryStepReport struct {
	Action   string `json:"action"`
	Location string `json:"location"`
	Detail   string `json:"detail"`
	Status   string `json:"status"`
	Output   string `json:"output,omitempty"`
}

type wsCarryStep struct {
	Action          string
	Location        string
	Detail          string
	DeviceScript    string
	HasDeviceScript bool
	SuccessorScript string
	HasSuccScript   bool
}

type wsLeaveOut struct {
	Junk   wsJunk
	Listed bool
}

func (l *wsLeaveOut) excludes(tree string, hasTree bool) string {
	patterns := slices.Clone(wsCarryLitter)
	byName := false
	if hasTree {
		if l.Junk.Judged[tree] {
			var folders []string
			prefix := tree + "/"
			for _, f := range l.Junk.foldersUnder(tree) {
				if rel, ok := strings.CutPrefix(f, prefix); ok && wsRsyncLiteral(rel) {
					folders = append(folders, "/"+rel+"/")
				}
			}
			sort.Strings(folders)
			patterns = append(patterns, folders...)
		} else {
			byName = true
		}
	} else {
		byName = !l.Listed
	}
	if byName {
		patterns = append(patterns, wsCarryRebuildable...)
	}
	var b strings.Builder
	for _, p := range patterns {
		b.WriteString(" --exclude=")
		b.WriteString(shellQuote(p))
	}
	return b.String()
}

func (l *wsLeaveOut) says(tree string) string {
	if l.Junk.By != "" && l.Junk.Judged[tree] {
		return fmt.Sprintf("junk left out as %s judged it", l.Junk.By)
	}
	return "rebuildable folders left out by name"
}

func wsRsyncLiteral(rel string) bool {
	if strings.ContainsAny(rel, "*?[\\\n") {
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".git" {
			return false
		}
	}
	return true
}

type wsTransport struct {
	Device          string
	Successor       string
	SuccessorTarget string
	Operation       string
	Prelude         string
	ReplaceInto     string
	LeaveOut        wsLeaveOut
}

func wsNewTransport(config, device, successor, replaceInto string) (wsTransport, error) {
	target, err := wsFleetDeviceTarget(config, successor)
	if err != nil {
		return wsTransport{}, err
	}
	prelude, err := wsFleetSSHPrelude(config, successor)
	if err != nil {
		return wsTransport{}, err
	}
	return wsTransport{
		Device:          device,
		Successor:       successor,
		SuccessorTarget: target,
		Operation:       wsOperationID(),
		Prelude:         prelude,
		ReplaceInto:     replaceInto,
		LeaveOut:        wsLeaveOut{Junk: wsNewJunk()},
	}, nil
}

type wsPlanScope struct {
	GitWork            bool
	PushedRepositories bool
}

var wsPlanScopeCarry = wsPlanScope{GitWork: true, PushedRepositories: false}

func wsLeaveOutFor(config, device string, manifest *WorkspaceManifest, gaps []wsGap, scope wsPlanScope) wsLeaveOut {
	junk := wsNewJunk()
	if a, ok := bridgeFor(componentsDir(), wsJunkCapability, nil); ok {
		junk.By = cmp.Or(a.Name, a.Command)
	}
	trees := wsWholeTrees(gaps, scope)
	if junk.By != "" && len(trees) > 0 {
		here, _ := wsIsLocalDevice(config, device)
		for _, tree := range trees {
			p := filepath.Join(manifest.Home, tree)
			ans, err := wsBridgeAskHere(config, device, here, wsJunkCapability, []string{p}, "", wsJunkTimeout)
			if err != nil {
				junk.Unjudged = append(junk.Unjudged, [2]string{tree, err.Error()})
				continue
			}
			if err := junk.take(tree, string(ans.json)); err != nil {
				junk.Unjudged = append(junk.Unjudged, [2]string{tree, err.Error()})
			}
		}
	}
	return wsLeaveOut{
		Junk:   junk,
		Listed: slices.Contains(manifest.Capabilities, wsJunkCapability),
	}
}

func wsWholeTrees(gaps []wsGap, scope wsPlanScope) []string {
	outermost := wsOutermostMissing(gaps, scope)
	trees := slices.Clone(outermost)
	for _, g := range gaps {
		if g.Kind == wsGapRepositoryWork && len(g.Ignored) > 0 {
			nested := false
			for _, parent := range outermost {
				if strings.HasPrefix(g.Repository.DevicePath, parent+"/") {
					nested = true
					break
				}
			}
			if !nested {
				trees = append(trees, g.Repository.DevicePath)
			}
		}
	}
	sort.Strings(trees)
	return slices.Compact(trees)
}

func wsOutermostMissing(gaps []wsGap, scope wsPlanScope) []string {
	set := map[string]bool{}
	for _, g := range gaps {
		switch g.Kind {
		case wsGapMissingRepository:
			set[g.Path] = true
		case wsGapCloneNeeded:
			if scope.PushedRepositories {
				set[g.Path] = true
			}
		}
	}
	all := wsSortedMapKeys(set)
	var out []string
	for _, p := range all {
		nested := false
		for _, other := range all {
			if other != p && strings.HasPrefix(p, other+"/") {
				nested = true
				break
			}
		}
		if !nested {
			out = append(out, p)
		}
	}
	return out
}

func wsCarryWorkspace(opts CarryOptions) (CarryReport, error) {
	if err := wsValidateDeviceName(opts.Device); err != nil {
		return CarryReport{}, err
	}
	if err := wsValidateDeviceName(opts.Successor); err != nil {
		return CarryReport{}, err
	}
	retireOpts := func() RetireOptions {
		return RetireOptions{
			Config:    opts.Config,
			Device:    opts.Device,
			Successor: opts.Successor,
			Roots:     opts.Roots,
			Details:   false,
			Services:  false,
			Skip:      opts.Skip,
		}
	}
	analysis, err := wsAnalyzeRetire(retireOpts())
	if err != nil {
		return CarryReport{}, err
	}
	replaceInto := ""
	if opts.ReplaceOlder {
		replaceInto = analysis.SuccessorHome
	}
	transport, err := wsNewTransport(opts.Config, opts.Device, opts.Successor, replaceInto)
	if err != nil {
		return CarryReport{}, err
	}
	transport.LeaveOut = wsLeaveOutFor(opts.Config, opts.Device, &analysis.DeviceManifest, analysis.Gaps, wsPlanScopeCarry)
	steps, err := wsPlanScoped(analysis.Gaps, &transport, wsPlanScopeCarry)
	if err != nil {
		return CarryReport{}, err
	}
	needsAttention := []string{}
	for _, f := range analysis.Report.Findings {
		if f.Severity == "blocker" && slices.Contains(wsUncarriable, f.Code) {
			needsAttention = append(needsAttention, f.Code+" "+f.Location)
		}
	}
	report := CarryReport{
		SchemaVersion:         wsCarrySchema,
		Device:                opts.Device,
		Successor:             opts.Successor,
		Operation:             transport.Operation,
		ObservedAtUnixSeconds: wsObservedAtUnixSeconds(),
		Executed:              opts.Execute,
		BlockersBefore:        analysis.Report.Counts.Blockers,
		Steps:                 []CarryStepReport{},
		NeedsAttention:        needsAttention,
	}
	if !opts.Execute {
		for _, s := range steps {
			report.Steps = append(report.Steps, CarryStepReport{
				Action:   s.Action,
				Location: s.Location,
				Detail:   s.Detail,
				Status:   "planned",
			})
		}
		return report, nil
	}
	for _, s := range steps {
		status, output := wsRunCarryStep(opts.Config, opts.Device, opts.Successor, &s)
		report.Steps = append(report.Steps, CarryStepReport{
			Action:   s.Action,
			Location: s.Location,
			Detail:   s.Detail,
			Status:   status,
			Output:   output,
		})
		if err := wsSaveCarryReport(&report); err != nil {
			return CarryReport{}, err
		}
	}
	after, err := wsAnalyzeRetire(retireOpts())
	if err != nil {
		return CarryReport{}, err
	}
	ready := after.Report.Ready
	blockers := after.Report.Counts.Blockers
	report.ReadyAfter = &ready
	report.BlockersAfter = &blockers
	if err := wsSaveCarryReport(&report); err != nil {
		return CarryReport{}, err
	}
	return report, nil
}

func wsRunCarryStep(config, device, successor string, step *wsCarryStep) (string, string) {
	var out strings.Builder
	runs := []struct {
		dev    string
		script string
		has    bool
	}{
		{device, step.DeviceScript, step.HasDeviceScript},
		{successor, step.SuccessorScript, step.HasSuccScript},
	}
	for _, r := range runs {
		if !r.has {
			continue
		}
		ok, text, err := wsRunCarryScript(config, r.dev, r.script)
		if err != nil {
			out.WriteString(err.Error())
			return "failed", out.String()
		}
		trimmed := strings.TrimSpace(text)
		if out.Len() > 0 && trimmed != "" {
			out.WriteByte('\n')
		}
		out.WriteString(trimmed)
		if !ok {
			return "failed", out.String()
		}
	}
	return "done", out.String()
}

var wsRunCarryScriptFunc = wsRunCarryScriptDefault

func wsRunCarryScript(config, device, script string) (bool, string, error) {
	return wsRunCarryScriptFunc(config, device, script)
}

func wsRunCarryScriptDefault(config, device, script string) (bool, string, error) {
	local, err := wsIsLocalDevice(config, device)
	if err != nil {
		return false, "", err
	}
	if local {
		res := wsRunBoundedCmd(exec.Command("sh", "-c", script), wsStepOutputLimit, wsStepTimeout)
		if res.err != nil {
			return false, "", res.err
		}
		return res.code == 0 && !res.timedOut, res.stdout + res.stderr, nil
	}
	res, err := wsFleetExecBounded(config, device, []string{"sh", "-c", script}, "", wsStepOutputLimit, wsStepTimeout)
	if err != nil {
		return false, "", fmt.Errorf("run carry step on %s: %w", device, err)
	}
	return res.success, res.stdout + res.stderr, nil
}

func wsSaveCarryReport(report *CarryReport) error {
	path := filepath.Join(wsStateDir(), "carry", report.Operation+".json")
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return wsWritePrivateFile(path, raw)
}

func wsOperationID() string {
	return fmt.Sprintf("%x", wsObservedAtUnixSeconds())
}

func wsPlanScoped(gaps []wsGap, transport *wsTransport, scope wsPlanScope) ([]wsCarryStep, error) {
	outermost := wsOutermostMissing(gaps, scope)
	var steps []wsCarryStep

	for _, p := range outermost {
		if err := wsValidateHomeRelative(p); err != nil {
			return nil, err
		}
		steps = append(steps, wsCarryStep{
			Action:          "copy-repository",
			Location:        "~/" + p,
			Detail:          fmt.Sprintf("no checkout on %s; copy it whole, history included, %s", transport.Successor, transport.LeaveOut.says(p)),
			DeviceScript:    wsCopyTreeScript(transport, p),
			HasDeviceScript: true,
		})
	}

	for _, g := range gaps {
		if g.Kind != wsGapHeadDiffers {
			continue
		}
		if err := wsValidateHomeRelative(g.Repository.DevicePath); err != nil {
			return nil, err
		}
		if err := wsValidateHomeRelative(g.Repository.SuccessorPath); err != nil {
			return nil, err
		}
		if g.Repository.DeviceHead == nil || !wsIsObjectID(*g.Repository.DeviceHead) {
			continue
		}
		head := *g.Repository.DeviceHead
		send, err := wsSendScript(transport, &g.Repository, []string{"--head", head})
		if err != nil {
			return nil, err
		}
		place, err := wsPlaceScript(transport, &g.Repository, []string{"--fast-forward", g.Branch})
		if err != nil {
			return nil, err
		}
		steps = append(steps, wsCarryStep{
			Action:          "fast-forward",
			Location:        "~/" + g.Repository.DevicePath,
			Detail:          fmt.Sprintf("%s on %s to %s if it is behind", g.Branch, transport.Successor, head[:8]),
			DeviceScript:    send,
			HasDeviceScript: true,
			SuccessorScript: place,
			HasSuccScript:   true,
		})
	}

	for _, g := range gaps {
		if g.Kind != wsGapRepositoryWork {
			continue
		}
		nested := false
		for _, parent := range outermost {
			if strings.HasPrefix(g.Repository.DevicePath, parent+"/") {
				nested = true
				break
			}
		}
		if nested {
			continue
		}
		if err := wsValidateHomeRelative(g.Repository.DevicePath); err != nil {
			return nil, err
		}
		if err := wsValidateHomeRelative(g.Repository.SuccessorPath); err != nil {
			return nil, err
		}
		var parts []string
		if len(g.Tips) > 0 {
			parts = append(parts, fmt.Sprintf("%d local-only branch tip(s)", len(g.Tips)))
		}
		if len(g.Stashes) > 0 {
			parts = append(parts, fmt.Sprintf("%d stash(es)", len(g.Stashes)))
		}
		if g.Dirty {
			parts = append(parts, "uncommitted work")
		}
		if len(parts) > 0 && scope.GitWork {
			pushScript, err := wsPushWorkScript(transport, &g.Repository, g.Dirty, g.Stashes, g.Tips)
			if err != nil {
				return nil, err
			}
			placeScript, err := wsPlaceScript(transport, &g.Repository, []string{
				"--message", fmt.Sprintf("carried from %s by lmice", transport.Device),
			})
			if err != nil {
				return nil, err
			}
			steps = append(steps, wsCarryStep{
				Action:          "carry-git-work",
				Location:        "~/" + g.Repository.DevicePath,
				Detail:          fmt.Sprintf("%s into ~/%s on %s", strings.Join(parts, ", "), g.Repository.SuccessorPath, transport.Successor),
				DeviceScript:    pushScript,
				HasDeviceScript: true,
				SuccessorScript: placeScript,
				HasSuccScript:   true,
			})
		}
		if len(g.Ignored) > 0 {
			for _, ig := range g.Ignored {
				if err := wsValidateCarryRelative(ig); err != nil {
					return nil, err
				}
			}
			steps = append(steps, wsCarryStep{
				Action:          "copy-ignored-state",
				Location:        "~/" + g.Repository.DevicePath,
				Detail:          fmt.Sprintf("%s where absent on %s", strings.Join(g.Ignored, ", "), transport.Successor),
				DeviceScript:    wsCopyPathsScript(transport, g.Repository.DevicePath, g.Repository.SuccessorPath, g.Ignored, true),
				HasDeviceScript: true,
			})
		}
	}

	for _, g := range gaps {
		switch g.Kind {
		case wsGapFilesOnly:
			if err := wsValidateHomeRelative(g.Root); err != nil {
				return nil, err
			}
			var paths []string
			for _, p := range g.Paths {
				full := wsJoinPath(g.Root, p)
				nested := false
				for _, parent := range outermost {
					if strings.HasPrefix(full, parent+"/") {
						nested = true
						break
					}
				}
				if !nested {
					if err := wsValidateCarryRelative(p); err != nil {
						return nil, err
					}
					paths = append(paths, p)
				}
			}
			for start := 0; start < len(paths); start += wsPathsPerStep {
				chunk := paths[start:min(start+wsPathsPerStep, len(paths))]
				steps = append(steps, wsCarryStep{
					Action:          "copy-files",
					Location:        "~/" + g.Root,
					Detail:          fmt.Sprintf("%d file(s) missing on %s%s", len(chunk), transport.Successor, wsPreviewPaths(chunk)),
					DeviceScript:    wsCopyPathsScript(transport, g.Root, g.Root, chunk, false),
					HasDeviceScript: true,
				})
			}
		case wsGapNewerOnDevice:
			if err := wsValidateHomeRelative(g.Root); err != nil {
				return nil, err
			}
			for _, p := range g.Paths {
				if err := wsValidateCarryRelative(p); err != nil {
					return nil, err
				}
			}
			for start := 0; start < len(g.Paths); start += wsPathsPerStep {
				chunk := g.Paths[start:min(start+wsPathsPerStep, len(g.Paths))]
				if transport.ReplaceInto != "" {
					steps = append(steps, wsCarryStep{
						Action:          "replace-older-files",
						Location:        "~/" + g.Root,
						Detail:          fmt.Sprintf("%d newer file(s) replace older copies, which are kept in the carry archive%s", len(chunk), wsPreviewPaths(chunk)),
						DeviceScript:    wsReplaceOlderScript(transport, transport.ReplaceInto, g.Root, chunk),
						HasDeviceScript: true,
					})
				} else {
					steps = append(steps, wsCarryStep{
						Action:          "place-newer-copies",
						Location:        "~/" + g.Root,
						Detail:          fmt.Sprintf("%d newer file(s) placed beside the originals as *.from-%s.*%s", len(chunk), transport.Device, wsPreviewPaths(chunk)),
						DeviceScript:    wsNewerCopiesScript(transport, g.Root, chunk),
						HasDeviceScript: true,
					})
				}
			}
		}
	}
	return steps, nil
}

func wsPreviewPaths(paths []string) string {
	switch len(paths) {
	case 0:
		return ""
	case 1:
		return ": " + paths[0]
	default:
		return fmt.Sprintf(": %s and %d more", paths[0], len(paths)-1)
	}
}

func wsJoinPath(root, p string) string {
	if root == "" {
		return p
	}
	if p == "" {
		return root
	}
	return root + "/" + p
}

func wsValidateHomeRelative(p string) error {
	if p == "" {
		return errors.New("carry refuses to act on the whole home directory")
	}
	return wsValidateCarryRelative(p)
}

func wsValidateCarryRelative(p string) error {
	trimmed := strings.TrimRight(p, "/")
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || trimmed == wsPathListDelimiter || wsHasControl(trimmed) {
		return fmt.Errorf("refusing to carry unsafe path %q", p)
	}
	for _, part := range strings.Split(trimmed, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("refusing to carry unsafe path %q", p)
		}
	}
	return nil
}

const wsRsyncFlavor = "help=$(rsync --help 2>&1 || true)\nPA=; Q=0\ncase \"$help\" in *--old-args*) ;; *--protect-args*) PA=--protect-args ;; *) Q=1 ;; esac\n"

func wsRsyncDestination(transport *wsTransport, p string) string {
	return fmt.Sprintf(
		"if [ \"$Q\" = 0 ]; then D=%s; else D=%s; fi\n",
		shellQuote(transport.SuccessorTarget+":"+p),
		shellQuote(transport.SuccessorTarget+":"+shellQuote(p)),
	)
}

func wsRsyncOptions(extra, excludes string) string {
	opts := fmt.Sprintf("-a --ignore-existing --partial-dir=%s $PA -e \"sh $LINUXMICE_SSH\"%s", wsPartialDir, excludes)
	if extra != "" {
		opts += " " + extra
	}
	return opts
}

func wsMkdirRsyncPath(dest string) string {
	return shellQuote("mkdir -p " + shellQuote(dest) + " && rsync")
}

func wsCopyTreeScript(transport *wsTransport, p string) string {
	return fmt.Sprintf(
		"set -eu\n%s%scd \"$HOME\"\n%srsync %s -- %s \"$D\"\necho %s\n",
		transport.Prelude,
		wsRsyncFlavor,
		wsRsyncDestination(transport, p+"/"),
		wsRsyncOptions("--rsync-path="+wsMkdirRsyncPath(p), transport.LeaveOut.excludes(p, true)),
		shellQuote(p+"/"),
		shellQuote("copied ~/"+p),
	)
}

func wsCopyPathsScript(transport *wsTransport, sourceRoot, destRoot string, paths []string, recursive bool) string {
	trimmed := make([]string, len(paths))
	for i, p := range paths {
		trimmed[i] = strings.TrimRight(p, "/")
	}
	recFlag := ""
	if recursive {
		recFlag = " -r"
	}
	extra := fmt.Sprintf("--files-from=\"$list\"%s --rsync-path=%s", recFlag, wsMkdirRsyncPath(destRoot))
	return fmt.Sprintf(
		"set -eu\n%s%slist=$(mktemp \"${TMPDIR:-/tmp}/linuxmice-carry.XXXXXX\"); trap 'rm -f \"$list\" \"$LINUXMICE_SSH\"' 0\ncat > \"$list\" <<'%s'\n%s\n%s\ncd \"$HOME\"/%s\n%srsync %s -- ./ \"$D\"\necho %s\n",
		transport.Prelude,
		wsRsyncFlavor,
		wsPathListDelimiter,
		strings.Join(trimmed, "\n"),
		wsPathListDelimiter,
		shellQuote(sourceRoot),
		wsRsyncDestination(transport, destRoot+"/"),
		wsRsyncOptions(extra, transport.LeaveOut.excludes(sourceRoot, recursive)),
		shellQuote(fmt.Sprintf("copied %d path(s)", len(paths))),
	)
}

func wsNewerCopiesScript(transport *wsTransport, root string, paths []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "set -eu\n%s%scd \"$HOME\"/%s\n", transport.Prelude, wsRsyncFlavor, shellQuote(root))
	opts := wsRsyncOptions("", transport.LeaveOut.excludes("", false))
	for _, p := range paths {
		sibling := wsCarriedSiblingName(p, transport.Device)
		b.WriteString(wsRsyncDestination(transport, wsJoinPath(root, sibling)))
		fmt.Fprintf(&b, "rsync %s -- %s \"$D\"\n", opts, shellQuote(p))
	}
	fmt.Fprintf(&b, "echo %s\n", shellQuote(fmt.Sprintf("placed %d newer copies", len(paths))))
	return b.String()
}

func wsReplaceOlderScript(transport *wsTransport, home, root string, paths []string) string {
	archive := fmt.Sprintf("%s/.local/share/linuxmice/carry/%s/%s/replaced/%s", home, transport.Device, transport.Operation, root)
	extra := fmt.Sprintf("--update --backup --backup-dir=%s --files-from=\"$list\"", shellQuote(archive))
	opts := strings.Replace(wsRsyncOptions(extra, transport.LeaveOut.excludes("", false)), "--ignore-existing ", "", 1)
	return fmt.Sprintf(
		"set -eu\n%s%slist=$(mktemp \"${TMPDIR:-/tmp}/linuxmice-carry.XXXXXX\"); trap 'rm -f \"$list\" \"$LINUXMICE_SSH\"' 0\ncat > \"$list\" <<'%s'\n%s\n%s\ncd \"$HOME\"/%s\n%srsync %s -- ./ \"$D\"\necho %s\n",
		transport.Prelude,
		wsRsyncFlavor,
		wsPathListDelimiter,
		strings.Join(paths, "\n"),
		wsPathListDelimiter,
		shellQuote(root),
		wsRsyncDestination(transport, root+"/"),
		opts,
		shellQuote(fmt.Sprintf("replaced %d file(s); older copies in %s", len(paths), archive)),
	)
}

func wsCarryArguments(transport *wsTransport) []string {
	return []string{"--from", transport.Device, "--operation", transport.Operation}
}

func wsSendScript(transport *wsTransport, repo *wsRepoPair, extra []string) (string, error) {
	to := fmt.Sprintf("%s:%s", transport.SuccessorTarget, repo.SuccessorPath)
	args := append([]string{to}, wsCarryArguments(transport)...)
	args = append(args, extra...)
	send, err := wsBridgeShell(wsCarrySendCap, transport.Device, args)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"set -eu\n%scd \"$HOME\"/%s\nGIT_SSH_COMMAND=\"sh $LINUXMICE_SSH\"; export GIT_SSH_COMMAND\n%s",
		transport.Prelude,
		shellQuote(repo.DevicePath),
		send,
	), nil
}

func wsPlaceScript(transport *wsTransport, repo *wsRepoPair, extra []string) (string, error) {
	args := append(wsCarryArguments(transport), extra...)
	place, err := wsBridgeShell(wsCarryPlaceCap, transport.Successor, args)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"set -eu\ncd \"$HOME\"/%s\n%s",
		shellQuote(repo.SuccessorPath),
		place,
	), nil
}

func wsPushWorkScript(transport *wsTransport, repo *wsRepoPair, dirty bool, stashes, tips []string) (string, error) {
	for _, c := range append(slices.Clone(stashes), tips...) {
		if !wsIsObjectID(c) {
			return "", fmt.Errorf("refusing to carry non-commit id %q", c)
		}
	}
	var extra []string
	for _, tip := range tips {
		extra = append(extra, "--tip", tip)
	}
	for _, stash := range stashes {
		extra = append(extra, "--stash", stash)
	}
	if dirty {
		extra = append(extra,
			"--worktree",
			"--message",
			fmt.Sprintf("wip(%s): uncommitted work carried by lmice workspace carry", transport.Device),
		)
	}
	return wsSendScript(transport, repo, extra)
}
