package main

// `lmice flows`: every way data moves between devices, in one read-only list:
// what moves, from where to where, how, why, when, and how the last run went.
//
// Nothing here moves anything. It reads this device's settings (sync.toml,
// the fleet file, backups.toml, github.toml, attention.toml, the vault's plain
// part) and asks each reachable Linux or macOS device one short question in
// parallel: its folders under `~/Documents`, its sync baselines, when work was
// last handed over, its release-update timer and its copy of the nightly
// backups. Offline devices are skipped at once (Tailscale says so), so the
// whole run stays within a few seconds.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/internal/vault"
)

const (
	flowsSchema           = "linuxmice.flows.v1"
	flowsProbeTimeout     = 8 * time.Second
	flowsSyncStaleSeconds = uint64(3 * 86400)
	flowsDailyStaleSec    = uint64(2*86400 + 6*3600)
	flowsBaselineSchema   = "linuxmice.workspace.sync-baseline.v1"
	flowsCaptureStateRel  = ".local/state/linuxmice/fleet-capture.json"
	flowsGitHub           = "github"
	flowsForgejo          = "forgejo"
)

var cmdFlows = Command{
	Name:    "flows",
	About:   "Every way data moves between devices: what, from where to where, how, why, when, last run",
	Details: "One read-only list of everything that copies data between devices and services: the folders lmice sync keeps level (only those under ~/Documents that both devices have), the end-of-day handoff, checkouts kept current, backup pulls and the nightly encrypted backup, the GitHub copies, the nightly fleet capture, tool releases and where the vault writes secrets (names only). Each flow says what moves, how, why, when it runs, when it last ran and whether that is fresh. Reachable devices are asked one short question each, in parallel; offline ones are skipped.",
	Example: "lmice flows; lmice flows --format json",
	Changes: false,
	Data:    dataShows,
	options: "Options: --config FILE, -o json\n",
	run:     runFlows,
}

// FlowEndpoint is one participant in `lmice flows -o json`.
type FlowEndpoint struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	OS     string `json:"os,omitempty"`
	Host   string `json:"host,omitempty"`
	Online *bool  `json:"online"`
}

// FlowItem is one path/item inside a Flow.
type FlowItem struct {
	Path   string `json:"path"`
	Detail string `json:"detail"`
}

// Flow is one data flow in `lmice flows -o json`.
type Flow struct {
	ID                 string     `json:"id"`
	Kind               string     `json:"kind"`
	From               string     `json:"from"`
	To                 string     `json:"to"`
	Bidirectional      bool       `json:"bidirectional"`
	Title              string     `json:"title"`
	What               string     `json:"what"`
	Items              []FlowItem `json:"items"`
	How                string     `json:"how"`
	Why                string     `json:"why"`
	When               string     `json:"when"`
	Scheduled          bool       `json:"scheduled"`
	Command            string     `json:"command"`
	LastRunUnixSeconds *uint64    `json:"last_run_unix_seconds"`
	LastResult         string     `json:"last_result"`
	State              string     `json:"state"`
	Detail             string     `json:"detail"`
}

// FlowsReport is `lmice flows -o json`.
type FlowsReport struct {
	SchemaVersion         string         `json:"schema_version"`
	ObservedAtUnixSeconds uint64         `json:"observed_at_unix_seconds"`
	Device                string         `json:"device"`
	Endpoints             []FlowEndpoint `json:"endpoints"`
	Flows                 []Flow         `json:"flows"`
	Notes                 []string       `json:"notes"`
}

type flowToolsTimer struct {
	at     *uint64
	result string
}

type flowProbe struct {
	reached        *bool
	detail         string
	os             string
	dirs           map[string]bool
	baselines      map[string]*uint64
	handoff        *uint64
	tools          *flowToolsTimer
	hasBackupCopy  bool
	backupCopyTime *uint64
}

type flowSyncPair struct {
	devices  [2]string
	roots    []string
	skip     []string
	baseline string
}

type flowBackupPull struct {
	Name             string  `json:"name"`
	From             string  `json:"from"`
	To               string  `json:"to"`
	State            string  `json:"state"`
	Copies           int     `json:"copies"`
	Bytes            uint64  `json:"bytes"`
	Newest           *string `json:"newest"`
	NewestAgeSeconds *uint64 `json:"newest_age_seconds"`
	Retention        string  `json:"retention"`
	Detail           string  `json:"detail"`
}

type flowBackupsReport struct {
	Device    string           `json:"device"`
	Status    string           `json:"status"`
	Detail    string           `json:"detail"`
	Scheduled bool             `json:"scheduled"`
	Pulls     []flowBackupPull `json:"pulls"`
}

type flowCaptureState struct {
	At     uint64 `json:"at"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Replaced by tests so they never reach SSH, git, or external binaries.
var (
	flowsNowFunc         = func() uint64 { return uint64(time.Now().Unix()) }
	flowsProbeDeviceFunc = flowsProbeDevice
	flowsBackupsFunc     = flowsBackupsStatus
	flowsSchedulesFunc   = func(config, device string) (SchedulesReport, error) {
		return deviceSchedules(newToolsFleet(config), device), nil
	}
	flowsGithubFunc      = ghmStatus
	flowsVaultRemoteFunc = func() string { return vault.RemoteDevice() }
	flowsVaultListFunc   = func() (vault.VaultReport, error) { return vault.List(""), nil }
	flowsGitRemoteFunc   = flowsGitOriginRemote
)

func uint64Ptr(v uint64) *uint64 { return &v }

func flowsShellPath(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return `"$HOME"/` + shellWord(rest)
	}
	if path == "~" {
		return `"$HOME"`
	}
	return shellWord(path)
}

func flowsProbeScript(backups, pattern string) string {
	globOK := pattern != ""
	for i := 0; i < len(pattern) && globOK; i++ {
		c := pattern[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._-*", c) >= 0) {
			globOK = false
		}
	}
	backupPart := ""
	if strings.HasPrefix(backups, "~/") && !strings.Contains(backups, "..") && globOK {
		backupPart = fmt.Sprintf(
			"b=%s\nif [ -d \"$b\" ]; then n=0; for f in \"$b\"/%s; do [ -f \"$f\" ] || continue; m=$(mt \"$f\"); [ \"${m:-0}\" -gt \"$n\" ] && n=$m; done; echo \"backupcopy=$n\"; fi\n",
			flowsShellPath(backups), pattern)
	}
	return `export LC_ALL=C
mt() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null; }
echo "os=$(uname -s)"
if cd "$HOME/Documents" 2>/dev/null; then for e in */; do e="${e%/}"; [ -d "$e" ] && [ ! -L "$e" ] && printf 'dir=%s\n' "$e"; done; fi
s="${XDG_STATE_HOME:-$HOME/.local/state}/linuxmice/continuity"
for f in "$s"/sync/*--*.json; do [ -f "$f" ] || continue; u=$(head -c 400 "$f" | tr -d ' \n' | sed -n 's/.*"updated_at_unix_seconds":\([0-9]*\).*/\1/p'); echo "baseline=$(basename "$f" .json)|$u"; done
h=0; for f in "$s"/*.json "$s"/carry/*.json; do [ -f "$f" ] || continue; m=$(mt "$f"); [ "${m:-0}" -gt "$h" ] && h=$m; done; echo "handoff=$h"
if command -v systemctl >/dev/null 2>&1; then
  export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  if systemctl --user is-enabled lmice-tools.timer >/dev/null 2>&1; then
    t=$(systemctl --user show lmice-tools.timer -p LastTriggerUSec --value 2>/dev/null); u=
    [ -n "$t" ] && [ "$t" != n/a ] && u=$(date -d "$t" +%s 2>/dev/null)
    echo "tools=$u|$(systemctl --user show lmice-tools.service -p Result --value 2>/dev/null)"
  fi
elif command -v launchctl >/dev/null 2>&1; then
  launchctl list 2>/dev/null | grep -q 'com\.linuxmice\.tools$' && echo "tools=|"
fi
` + backupPart + "true\n"
}

func flowsPositiveUint(text string) *uint64 {
	v, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	if err != nil || v == 0 {
		return nil
	}
	return &v
}

func flowsParseProbe(output string) flowProbe {
	p := flowProbe{
		reached:   boolPtr(true),
		dirs:      map[string]bool{},
		baselines: map[string]*uint64{},
	}
	for _, line := range strings.Split(output, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "os":
			p.os = strings.TrimSpace(v)
		case "dir":
			if v != "" && !strings.HasPrefix(v, ".") && v != "*" {
				p.dirs[v] = true
			}
		case "baseline":
			name, at, _ := strings.Cut(v, "|")
			p.baselines[name] = flowsPositiveUint(at)
		case "handoff":
			p.handoff = flowsPositiveUint(v)
		case "tools":
			at, res, _ := strings.Cut(v, "|")
			p.tools = &flowToolsTimer{at: flowsPositiveUint(at), result: strings.TrimSpace(res)}
		case "backupcopy":
			p.hasBackupCopy = true
			p.backupCopyTime = flowsPositiveUint(v)
		}
	}
	return p
}

func flowsProbeDevice(m Machine, thisDevice, script string) flowProbe {
	if why := boundary(dataShows, "flows", m, thisDevice, overSSH()); why != "" {
		return flowProbe{reached: boolPtr(false), detail: why}
	}
	if m.ID != thisDevice {
		if why := runOnAway(m, thisDevice); why != "" {
			return flowProbe{reached: boolPtr(false), detail: why}
		}
	}
	if m.Windows {
		return flowProbe{}
	}
	r := runOn(m, thisDevice, []string{"sh", "-s"}, script, flowsProbeTimeout)
	if r.TimedOut {
		return flowProbe{reached: boolPtr(false), detail: "timed out"}
	}
	if !r.Started || (r.Err != nil && r.Stdout == "") {
		detail := firstLine(strings.TrimSpace(r.Stderr))
		if detail == "" && r.Err != nil {
			detail = r.Err.Error()
		}
		return flowProbe{reached: boolPtr(false), detail: detail}
	}
	return flowsParseProbe(r.Stdout)
}

func flowsProbeAll(machines []Machine, thisDevice, script string) map[string]flowProbe {
	type result struct {
		name  string
		probe flowProbe
	}
	results := make([]result, len(machines))
	var wg sync.WaitGroup
	for i, m := range machines {
		wg.Add(1)
		go func(i int, m Machine) {
			defer wg.Done()
			results[i] = result{name: m.ID, probe: flowsProbeDeviceFunc(m, thisDevice, script)}
		}(i, m)
	}
	wg.Wait()
	out := make(map[string]flowProbe, len(results))
	for _, r := range results {
		out[r.name] = r.probe
	}
	return out
}

func flowsSyncSettingsPath() (string, error) {
	if path := os.Getenv("LINUXMICE_SYNC_CONFIG"); path != "" {
		return path, nil
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "linuxmice", "sync.toml"), nil
	}
	home := fleetHome()
	if home == "" {
		return "", errors.New("HOME is not set")
	}
	return filepath.Join(home, ".config", "linuxmice", "sync.toml"), nil
}

func flowsContinuityStateDir() string {
	if dir := os.Getenv("LINUXMICE_CONTINUITY_STATE_DIR"); dir != "" {
		return dir
	}
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "linuxmice", "continuity")
	}
	home := fleetHome()
	if home == "" {
		home = "."
	}
	return filepath.Join(home, ".local", "state", "linuxmice", "continuity")
}

func flowsBaselinePath(a, b string) string {
	first, second := a, b
	if b < a {
		first, second = b, a
	}
	return filepath.Join(flowsContinuityStateDir(), "sync", first+"--"+second+".json")
}

func flowsSyncPairs() ([]flowSyncPair, error) {
	path, err := flowsSyncSettingsPath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	doc, err := toml.Parse(string(raw))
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
	pairs := make([]flowSyncPair, 0, len(cfg.Pair))
	for _, p := range cfg.Pair {
		if len(p.Devices) != 2 {
			return nil, fmt.Errorf("parse %s: pair.devices must have 2 devices", path)
		}
		pairs = append(pairs, flowSyncPair{
			devices:  [2]string{p.Devices[0], p.Devices[1]},
			roots:    p.Roots,
			skip:     p.Skip,
			baseline: flowsBaselinePath(p.Devices[0], p.Devices[1]),
		})
	}
	return pairs, nil
}

func flowsBaselineSummary(path, device string) (uint64, map[string]int, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, fmt.Errorf("read sync baseline %s: %w", path, err)
	}
	var b struct {
		SchemaVersion        string                    `json:"schema_version"`
		UpdatedAtUnixSeconds uint64                    `json:"updated_at_unix_seconds"`
		Devices              map[string]map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return 0, nil, false, fmt.Errorf("parse sync baseline %s: %w", path, err)
	}
	if b.SchemaVersion != flowsBaselineSchema {
		return 0, nil, false, fmt.Errorf("unsupported sync baseline schema %s in %s", b.SchemaVersion, path)
	}
	counts := map[string]int{}
	for file := range b.Devices[device] {
		parts := strings.SplitN(file, "/", 3)
		if len(parts) == 3 && parts[0] == "Documents" && parts[1] != "" {
			counts[parts[1]]++
		}
	}
	return b.UpdatedAtUnixSeconds, counts, true, nil
}

func flowsBackupsStatus(config, hub string) (flowBackupsReport, error) {
	args := []string{"backups"}
	if hub != "" {
		args = append(args, "--device", hub)
	}
	if config != "" {
		args = append(args, "--config", config)
	}
	raw, err := lmiceJSON(args...)
	if err != nil {
		return flowBackupsReport{}, err
	}
	var errWrap struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &errWrap) == nil && errWrap.Error != nil && errWrap.Error.Message != "" {
		return flowBackupsReport{}, errors.New(errWrap.Error.Message)
	}
	var report flowBackupsReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return flowBackupsReport{}, fmt.Errorf("parse backups report: %w", err)
	}
	return report, nil
}

func flowsServerJobs(s fleetfile.Server, report SchedulesReport) Flow {
	failed := []string{}
	items := make([]FlowItem, 0, len(report.Schedules))
	for _, job := range report.Schedules {
		if job.On && job.LastResult == "failed" {
			failed = append(failed, job.Name)
		}
		offPart := ""
		if !job.On {
			offPart = "; off"
		}
		lastPart := ""
		if job.Last != "" {
			failSuffix := ""
			if job.LastResult == "failed" {
				failSuffix = ", failed"
			}
			lastPart = fmt.Sprintf("; last %s%s", job.Last, failSuffix)
		}
		items = append(items, FlowItem{
			Path:   job.Name,
			Detail: job.About + offPart + lastPart,
		})
	}
	what := s.Does
	if what == "" {
		what = "what the server runs on its own"
	}
	state := "ok"
	lastResult := "ok"
	detail := report.Detail
	if len(failed) > 0 {
		state = "failed"
		lastResult = "failed"
		detail = "failed last time: " + strings.Join(failed, ", ")
	}
	return Flow{
		ID:                 "jobs:" + s.Name,
		Kind:               "server-jobs",
		From:               s.Name,
		To:                 s.Name,
		Bidirectional:      false,
		Title:              "Jobs on " + s.Name,
		What:               what,
		Items:              items,
		How:                "systemd timers on the server: lmice's (lmice-*) and those of the projects that own part of it, marked [project]",
		Why:                "what a server does on its own (its deploys and backups) is part of what moves",
		When:               "on the server's own timers",
		Scheduled:          true,
		Command:            "lmice schedules --device " + s.Name,
		LastRunUnixSeconds: nil,
		LastResult:         lastResult,
		State:              state,
		Detail:             detail,
	}
}

func flowsSizeWords(bytes uint64) string {
	switch {
	case bytes < 1_000_000:
		return fmt.Sprintf("%d KB", (bytes+999)/1000)
	case bytes < 1_000_000_000:
		return fmt.Sprintf("%d MB", bytes/1_000_000)
	default:
		return fmt.Sprintf("%.1f GB", float64(bytes)/1e9)
	}
}

func flowsHomeRelative(path string) string {
	home := fleetHome()
	if home == "" {
		return path
	}
	rel, err := filepath.Rel(home, path)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return path
	}
	return "~/" + filepath.ToSlash(rel)
}

func flowsRemoteName(url string) string {
	trimmed := strings.TrimSuffix(strings.TrimSuffix(url, "/"), ".git")
	parts := strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == ':' })
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "/" + parts[len(parts)-1]
	}
	return "its remote"
}

func flowsAgeWords(seconds uint64) string {
	switch {
	case seconds < 3600:
		return fmt.Sprintf("%d min ago", seconds/60)
	case seconds < 172800:
		return fmt.Sprintf("%d h ago", seconds/3600)
	default:
		return fmt.Sprintf("%d days ago", seconds/86400)
	}
}

func flowsSatSub(a, b uint64) uint64 {
	if a <= b {
		return 0
	}
	return a - b
}

func flowsFreshness(last *uint64, now, staleAfter uint64) string {
	if last == nil {
		return "never"
	}
	if flowsSatSub(now, *last) > staleAfter {
		return "stale"
	}
	return "ok"
}

func flowsRanWords(last *uint64, now uint64) string {
	if last == nil {
		return "no run recorded"
	}
	return "last ran " + flowsAgeWords(flowsSatSub(now, *last))
}

func flowsSyncItems(pair flowSyncPair, first, second map[string]bool, counts map[string]int) []FlowItem {
	a, b := pair.devices[0], pair.devices[1]
	if len(pair.roots) > 0 {
		items := make([]FlowItem, 0, len(pair.roots))
		for _, root := range pair.roots {
			items = append(items, FlowItem{Path: root, Detail: "synced: named in sync.toml"})
		}
		return items
	}
	skipped := func(name string) bool {
		path := "~/Documents/" + name
		suffix := "/Documents/" + name
		for _, s := range pair.skip {
			if s == path || strings.HasSuffix(s, suffix) {
				return true
			}
		}
		return false
	}
	files := func(name string) string {
		if c, ok := counts[name]; ok {
			return fmt.Sprintf(", %d files at the last sync", c)
		}
		return ""
	}
	items := []FlowItem{}
	switch {
	case first != nil && second != nil:
		union := map[string]bool{}
		for name := range first {
			union[name] = true
		}
		for name := range second {
			union[name] = true
		}
		names := make([]string, 0, len(union))
		for name := range union {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			var detail string
			switch {
			case skipped(name):
				detail = "skipped (sync.toml)"
			case !first[name]:
				detail = "not synced: only on " + b
			case !second[name]:
				detail = "not synced: only on " + a
			default:
				detail = "synced: on both" + files(name)
			}
			items = append(items, FlowItem{Path: "~/Documents/" + name, Detail: detail})
		}
	case first != nil || second != nil:
		known, seen, missing := first, a, b
		if first == nil {
			known, seen, missing = second, b, a
		}
		names := make([]string, 0, len(known))
		for name := range known {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			detail := fmt.Sprintf("on %s; synced if %s has it too (%s not reached)%s", seen, missing, missing, files(name))
			if skipped(name) {
				detail = "skipped (sync.toml)"
			}
			items = append(items, FlowItem{Path: "~/Documents/" + name, Detail: detail})
		}
	default:
		names := make([]string, 0, len(counts))
		for name := range counts {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			items = append(items, FlowItem{
				Path:   "~/Documents/" + name,
				Detail: fmt.Sprintf("%d files at the last sync (neither device reached)", counts[name]),
			})
		}
	}
	return items
}

func flowsBuildSyncFlows(pairs []flowSyncPair, probes map[string]flowProbe, here string, now uint64, flows *[]Flow) {
	for _, pair := range pairs {
		a, b := pair.devices[0], pair.devices[1]
		x, y := a, b
		if b < a {
			x, y = b, a
		}
		key := x + "--" + y
		counts := map[string]int{}
		var last *uint64
		if at, folders, ok, err := flowsBaselineSummary(pair.baseline, a); err == nil && ok {
			last = uint64Ptr(at)
			counts = folders
		}
		for _, dev := range []string{a, b} {
			if p, ok := probes[dev]; ok {
				if at, exists := p.baselines[key]; exists && at != nil {
					if last == nil || *at > *last {
						last = uint64Ptr(*at)
					}
				}
			}
		}
		dirs := func(dev string) map[string]bool {
			if p, ok := probes[dev]; ok && p.reached != nil && *p.reached {
				return p.dirs
			}
			return nil
		}
		items := flowsSyncItems(pair, dirs(a), dirs(b), counts)
		synced := 0
		for _, it := range items {
			if strings.HasPrefix(it.Detail, "synced") {
				synced++
			}
		}
		state := flowsFreshness(last, now, flowsSyncStaleSeconds)
		what := "the folders named in sync.toml"
		if len(pair.roots) == 0 {
			what = fmt.Sprintf("every folder directly under ~/Documents that both devices have (%d now), minus skips", synced)
		}
		command := fmt.Sprintf("lmice workspace sync %s %s", a, b)
		if here == a {
			command = "lmice sync " + b
		} else if here == b {
			command = "lmice sync " + a
		}
		lastRes := ""
		if last != nil {
			lastRes = "ok"
		}
		var detail string
		switch state {
		case "never":
			detail = "no sync recorded on either device"
		case "stale":
			var at uint64
			if last != nil {
				at = *last
			}
			detail = fmt.Sprintf("last synced %s; changes since then are only on one device", flowsAgeWords(flowsSatSub(now, at)))
		default:
			var at uint64
			if last != nil {
				at = *last
			}
			detail = "last synced " + flowsAgeWords(flowsSatSub(now, at))
		}
		*flows = append(*flows, Flow{
			ID:                 fmt.Sprintf("sync:%s:%s", a, b),
			Kind:               "sync",
			From:               a,
			To:                 b,
			Bidirectional:      true,
			Title:              fmt.Sprintf("Shared folders between %s and %s", a, b),
			What:               what,
			Items:              items,
			How:                "over SSH, both ways: newer files replace older ones (the older copy is archived first); a file changed on both sides since the last sync becomes two copies (name.from-DEVICE.ext); git checkouts that are strictly behind are fast-forwarded, uncommitted or diverged git work is left to you. Deletions never propagate: a file removed on one device comes back from the other.",
			Why:                "so the same work is on both devices and either can carry on",
			When:               "by hand: lmice sync, lmice leave, lmice back",
			Scheduled:          false,
			Command:            command,
			LastRunUnixSeconds: last,
			LastResult:         lastRes,
			State:              state,
			Detail:             detail,
		})

		var handoff *uint64
		for _, dev := range []string{a, b} {
			if p, ok := probes[dev]; ok && p.handoff != nil {
				if handoff == nil || *p.handoff > *handoff {
					handoff = uint64Ptr(*p.handoff)
				}
			}
		}
		*flows = append(*flows, Flow{
			ID:                 fmt.Sprintf("handoff:%s:%s", a, b),
			Kind:               "handoff",
			From:               a,
			To:                 b,
			Bidirectional:      true,
			Title:              fmt.Sprintf("End-of-day handoff between %s and %s", a, b),
			What:               "today's work in the shared folders, uncommitted git work included",
			Items:              []FlowItem{},
			How:                "lmice leave moves today's work to the other device and continues there; lmice back brings it home. Moved checkouts keep the old copy under refs/lmice/switched/; nothing is deleted.",
			Why:                "to stop on one device and continue on the other without losing work",
			When:               "by hand",
			Scheduled:          false,
			Command:            "lmice leave; lmice back",
			LastRunUnixSeconds: handoff,
			LastResult:         "",
			State:              "manual",
			Detail:             "",
		})
	}
}

type outsideKey struct {
	name, kind, label, host string
}

type flowsRun struct {
	config   string
	here     string
	now      uint64
	hub      string
	fleet    fleetfile.Fleet
	declared []fleetfile.Device
	probes   map[string]flowProbe
	outside  map[outsideKey]bool
	flows    []Flow
	notes    []string
}

func (r *flowsRun) addOutside(name, kind, label, host string) {
	if r.outside == nil {
		r.outside = map[outsideKey]bool{}
	}
	r.outside[outsideKey{name: name, kind: kind, label: label, host: host}] = true
}

func (r *flowsRun) syncFlows() {
	pairs, err := flowsSyncPairs()
	if err != nil {
		r.notes = append(r.notes, "sync.toml: "+err.Error())
		return
	}
	flowsBuildSyncFlows(pairs, r.probes, r.here, r.now, &r.flows)
}

func (r *flowsRun) checkoutFlows() {
	for _, dev := range r.declared {
		if len(dev.Checkouts) == 0 {
			continue
		}
		r.addOutside(flowsGitHub, "outside", "GitHub", "")
		items := make([]FlowItem, 0, len(dev.Checkouts))
		for _, entry := range dev.Checkouts {
			detail := "on the device"
			if strings.HasPrefix(entry, "windows:") {
				detail = "in the Windows home, with Windows' own git"
			}
			items = append(items, FlowItem{Path: entry, Detail: detail})
		}
		r.flows = append(r.flows, Flow{
			ID:                 "checkouts:" + dev.Name,
			Kind:               "checkouts",
			From:               flowsGitHub,
			To:                 dev.Name,
			Bidirectional:      false,
			Title:              "Checkouts kept current on " + dev.Name,
			What:               fmt.Sprintf("%d git checkout(s) named in the fleet file", len(dev.Checkouts)),
			Items:              items,
			How:                "the git integration on the device fetches from the checkout's upstream, then fast-forwards only: never over local changes or local commits",
			Why:                "so a tool loaded from a checkout (LevelMeter in Brave, say) runs the latest code",
			When:               "by hand: lmice checkouts update",
			Scheduled:          false,
			Command:            "lmice checkouts --device " + dev.Name,
			LastRunUnixSeconds: nil,
			LastResult:         "",
			State:              "manual",
			Detail:             "lmice checkouts shows which are behind",
		})
	}
}

func (r *flowsRun) backupPullFlows(servers []fleetfile.Server) {
	report, err := flowsBackupsFunc(r.config, r.hub)
	if err != nil {
		r.notes = append(r.notes, fmt.Sprintf("backups on %s: %v", r.hub, err))
		return
	}
	if report.Status != "ok" {
		r.notes = append(r.notes, fmt.Sprintf("backups on %s: %s", report.Device, report.Detail))
		return
	}
	for _, pull := range report.Pulls {
		prefix, _, _ := strings.Cut(pull.From, "-")
		source := pull.From
		for _, s := range servers {
			if s.Route {
				continue
			}
			sPrefix, _, _ := strings.Cut(s.Name, "-")
			if sPrefix == prefix {
				source = s.Name
				break
			}
		}
		r.addOutside(source, "outside", fmt.Sprintf("server outside the fleet (SSH alias %s)", pull.From), "")
		var last *uint64
		if pull.NewestAgeSeconds != nil {
			last = uint64Ptr(flowsSatSub(r.now, *pull.NewestAgeSeconds))
		}
		state := "unknown"
		switch pull.State {
		case "ok":
			state = "ok"
		case "stale":
			state = "stale"
		case "empty":
			state = "never"
		}
		when := "by hand: lmice backups pull (not scheduled)"
		if report.Scheduled {
			when = "daily (lmice-backups timer)"
		}
		lastRes := ""
		if last != nil {
			lastRes = "ok"
		}
		detail := pull.Detail
		if detail == "" && pull.Newest != nil {
			detail = "newest copy " + *pull.Newest
		}
		r.flows = append(r.flows, Flow{
			ID:            "backup:" + pull.Name,
			Kind:          "backup",
			From:          source,
			To:            report.Device,
			Bidirectional: false,
			Title:         "Backup pull " + pull.Name,
			What:          "backups matching the pull's pattern, into " + pull.To,
			Items: []FlowItem{{
				Path:   pull.To,
				Detail: fmt.Sprintf("%d copies, %s; keeps %s", pull.Copies, flowsSizeWords(pull.Bytes), pull.Retention),
			}},
			How:                fmt.Sprintf("SSH with a key the server limits to reading its backup folder (alias %s); each copy is checked against its .sha256, older ones pruned", pull.From),
			Why:                "a copy of the server's backups off the server, in case it is lost",
			When:               when,
			Scheduled:          report.Scheduled,
			Command:            "lmice backups --device " + report.Device,
			LastRunUnixSeconds: last,
			LastResult:         lastRes,
			State:              state,
			Detail:             detail,
		})
	}
}

func (r *flowsRun) serverJobFlows(servers []fleetfile.Server) {
	active := make([]fleetfile.Server, 0, len(servers))
	for _, s := range servers {
		if !s.Route {
			active = append(active, s)
		}
	}
	type jobAns struct {
		server fleetfile.Server
		report SchedulesReport
		err    error
	}
	answers := make([]jobAns, len(active))
	var wg sync.WaitGroup
	for i, s := range active {
		wg.Add(1)
		go func(i int, s fleetfile.Server) {
			defer wg.Done()
			rep, err := flowsSchedulesFunc(r.config, s.Name)
			answers[i] = jobAns{server: s, report: rep, err: err}
		}(i, s)
	}
	wg.Wait()
	for _, ans := range answers {
		switch {
		case ans.err != nil:
			r.notes = append(r.notes, fmt.Sprintf("jobs on %s: %v", ans.server.Name, ans.err))
		case ans.report.Status == "error":
			r.notes = append(r.notes, fmt.Sprintf("jobs on %s: %s", ans.server.Name, ans.report.Detail))
		case len(ans.report.Schedules) > 0:
			r.flows = append(r.flows, flowsServerJobs(ans.server, ans.report))
		}
	}
}

func flowsLastBackupVerify() *VerifyReport {
	home := fleetHome()
	if home == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(home, verifyState))
	if err != nil {
		return nil
	}
	var report VerifyReport
	if json.Unmarshal(raw, &report) != nil {
		return nil
	}
	return &report
}

func (r *flowsRun) nightlyBackupFlow() {
	if r.fleet.Backups == "" {
		return
	}
	pattern := r.fleet.BackupPattern
	if pattern == "" {
		pattern = fleetfile.DefaultBackupPattern
	}
	verify := flowsLastBackupVerify()
	type holder struct {
		name string
		at   *uint64
	}
	holderNames := make([]string, 0)
	for name, p := range r.probes {
		if p.hasBackupCopy {
			holderNames = append(holderNames, name)
		}
	}
	sort.Strings(holderNames)
	holders := make([]holder, 0, len(holderNames))
	for _, name := range holderNames {
		holders = append(holders, holder{name: name, at: r.probes[name].backupCopyTime})
	}
	to := ""
	if len(holders) > 0 {
		to = holders[0].name
	} else if verify != nil {
		to = verify.Device
	}
	if to == "" {
		return
	}
	source := r.hub
	if verify != nil {
		start, _, _ := strings.Cut(pattern, "*")
		for _, b := range verify.Backups {
			if b.Device != to && strings.HasSuffix(b.File, ".tar.age") && strings.HasPrefix(b.File, start) {
				source = b.Device
				break
			}
		}
	}
	var copyAt *uint64
	for _, h := range holders {
		if h.name == to {
			copyAt = h.at
			break
		}
	}
	copyDetail := "no copies yet"
	switch {
	case copyAt != nil:
		copyDetail = "newest copy " + flowsAgeWords(flowsSatSub(r.now, *copyAt))
	case len(holders) == 0:
		copyDetail = to + " not reached"
	}
	items := []FlowItem{{Path: r.fleet.Backups, Detail: copyDetail}}
	if verify != nil {
		var verifiedAt uint64
		if verify.VerifiedAt > 0 {
			verifiedAt = uint64(verify.VerifiedAt)
		}
		items = append(items, FlowItem{
			Path:   "lmice backups verify",
			Detail: fmt.Sprintf("%s on %s, %s: %s", verify.Status, verify.Device, flowsAgeWords(flowsSatSub(r.now, verifiedAt)), verify.Detail),
		})
	}
	last := copyAt
	if last == nil && verify != nil {
		for _, b := range verify.Backups {
			if b.Device == to {
				last = uint64Ptr(flowsSatSub(r.now, b.AgeHours*3600))
				break
			}
		}
	}
	failed := verify != nil && verify.Status != "ok"
	lastRes := ""
	if failed {
		lastRes = "failed"
	} else if last != nil {
		lastRes = "ok"
	}
	state := flowsFreshness(last, r.now, flowsDailyStaleSec)
	if failed {
		state = "failed"
	}
	detail := ""
	if verify != nil {
		detail = verify.Detail
	}
	r.flows = append(r.flows, Flow{
		ID:                 "backup:nightly:" + to,
		Kind:               "backup",
		From:               source,
		To:                 to,
		Bidirectional:      false,
		Title:              "Nightly encrypted backup to the key holder",
		What:               fmt.Sprintf("the newest %s backup", pattern),
		Items:              items,
		How:                "made and encrypted (age) on the server every night; the device with the backup key pulls the newest copy and test-decrypts it",
		Why:                "the server's data and settings survive the server; only the backup key opens them",
		When:               "daily",
		Scheduled:          true,
		Command:            "lmice backups verify",
		LastRunUnixSeconds: last,
		LastResult:         lastRes,
		State:              state,
		Detail:             detail,
	})
}

func (r *flowsRun) githubCopyFlow() {
	report, err := flowsGithubFunc(r.config, r.hub)
	if err != nil {
		r.notes = append(r.notes, fmt.Sprintf("github on %s: %v", r.hub, err))
		return
	}
	if report.Status == "unset" || report.Status == "error" {
		return
	}
	r.addOutside(flowsGitHub, "outside", "GitHub", "")
	state := "unknown"
	switch report.Status {
	case "ok":
		state = "ok"
	case "stale":
		state = "stale"
	case "never":
		state = "never"
	case "failing":
		state = "failed"
	}
	items := []FlowItem{{
		Path:   "~/Mirrors/github",
		Detail: fmt.Sprintf("%d repositories of %s, %s", len(report.Repos), strings.Join(report.Owners, ", "), flowsSizeWords(report.TotalKiB*1024)),
	}}
	if report.Forgejo != "" {
		r.addOutside(flowsForgejo, "service", "Forgejo, self-hosted git", r.hub)
		fDetail := "no Forgejo token yet: copies stay on the device"
		if report.ForgejoReady {
			fDetail = "every copy pushed here too"
		}
		items = append(items, FlowItem{Path: report.Forgejo, Detail: fDetail})
	}
	when := "by hand: lmice github mirror (not scheduled)"
	if report.Scheduled {
		when = "nightly (lmice-github timer)"
	}
	lastRes := ""
	if state == "failed" {
		lastRes = "failed"
	} else if report.Finished != nil {
		lastRes = "ok"
	}
	r.flows = append(r.flows, Flow{
		ID:                 "github-copy",
		Kind:               "github-copy",
		From:               flowsGitHub,
		To:                 report.Device,
		Bidirectional:      false,
		Title:              "A copy of every GitHub repository",
		What:               "every repository of " + strings.Join(report.Owners, ", "),
		Items:              items,
		How:                "git fetch into bare copies that never lose a branch or a commit, then a mirror push to a private Forgejo organization",
		Why:                "if GitHub locks the account or a repository is deleted or rewritten",
		When:               when,
		Scheduled:          report.Scheduled,
		Command:            "lmice github --device " + report.Device,
		LastRunUnixSeconds: report.Finished,
		LastResult:         lastRes,
		State:              state,
		Detail:             report.Detail,
	})
}

func flowsLastCapture() *flowCaptureState {
	home := fleetHome()
	if home == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(home, flowsCaptureStateRel))
	if err != nil {
		return nil
	}
	var st flowCaptureState
	if json.Unmarshal(raw, &st) != nil {
		return nil
	}
	return &st
}

func flowsGitOriginRemote(dir string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", dir, "remote", "get-url", "origin").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (r *flowsRun) fleetCaptureFlow() {
	if r.here != r.hub {
		r.notes = append(r.notes, fmt.Sprintf("the fleet capture runs on %s; run lmice flows there to see it", r.hub))
		return
	}
	capture := flowsLastCapture()
	if capture == nil {
		return
	}
	dir := fleetfile.Dir()
	remote := flowsGitRemoteFunc(dir)
	to := r.hub
	if strings.Contains(remote, "github.com") {
		r.addOutside(flowsGitHub, "outside", "GitHub", "")
		to = flowsGitHub
	}
	itemDetail := "a local repository"
	if remote != "" {
		itemDetail = "pushed to " + flowsRemoteName(remote)
	}
	lastRes := "ok"
	switch capture.Status {
	case "failed":
		lastRes = "failed"
	case "incomplete":
		lastRes = "partial"
	}
	at := capture.At
	state := flowsFreshness(&at, r.now, flowsDailyStaleSec)
	if capture.Status == "failed" {
		state = "failed"
	} else if capture.Status == "incomplete" {
		state = "partial"
	}
	detail := capture.Detail
	if capture.Status == "partial" || capture.Status == "incomplete" {
		detail = "partial: " + capture.Detail
	}
	r.flows = append(r.flows, Flow{
		ID:                 "fleet-capture",
		Kind:               "fleet-capture",
		From:               r.hub,
		To:                 to,
		Bidirectional:      false,
		Title:              "Every device's settings into the fleet repository",
		What:               "what each device runs (settings files, timers, services, tools) next to the fleet file",
		Items:              []FlowItem{{Path: flowsHomeRelative(dir), Detail: itemDetail}},
		How:                "read from each reachable device over SSH, committed and pushed to the private fleet repository",
		Why:                "with the fleet file and last night's backup, any device can be rebuilt on a fresh machine",
		When:               "nightly (lmice-fleet timer)",
		Scheduled:          true,
		Command:            "lmice fleet capture --commit",
		LastRunUnixSeconds: &at,
		LastResult:         lastRes,
		State:              state,
		Detail:             detail,
	})
}

func (r *flowsRun) releaseFlows() {
	if r.fleet.ForgejoURL == "" {
		return
	}
	r.addOutside(flowsForgejo, "service", "Forgejo, self-hosted git", r.hub)
	r.flows = append(r.flows, Flow{
		ID:            "release:publish",
		Kind:          "release",
		From:          r.hub,
		To:            flowsForgejo,
		Bidirectional: false,
		Title:         "Releases published",
		What:          "signed builds of your own tools (lmice, micedale, ...)",
		Items: []FlowItem{{
			Path:   fmt.Sprintf("%s/%s/-/packages", r.fleet.ForgejoURL, r.fleet.ForgejoOwner),
			Detail: "package registry",
		}},
		How:                "built once, signed with minisign, uploaded to Forgejo's package registry",
		Why:                "devices install a checked build in seconds instead of compiling",
		When:               "by hand: lmice tools publish NAME, lmice tools roll NAME",
		Scheduled:          false,
		Command:            "lmice tools roll NAME",
		LastRunUnixSeconds: nil,
		LastResult:         "",
		State:              "manual",
		Detail:             "",
	})
	for _, dev := range r.declared {
		if len(dev.Tools) == 0 {
			continue
		}
		probe, hasProbe := r.probes[dev.Name]
		var timer *flowToolsTimer
		var reached *bool
		if hasProbe {
			timer = probe.tools
			reached = probe.reached
		}
		var last *uint64
		failed := false
		if timer != nil {
			last = timer.at
			failed = timer.result != "" && timer.result != "success"
		}
		state := "unknown"
		switch {
		case failed:
			state = "failed"
		case timer != nil:
			state = flowsFreshness(last, r.now, flowsDailyStaleSec)
		case reached != nil && *reached:
			state = "manual"
		}
		items := make([]FlowItem, 0, len(dev.Tools))
		for _, tool := range dev.Tools {
			items = append(items, FlowItem{Path: tool, Detail: ""})
		}
		when := "by hand: lmice tools roll NAME, lmice upkeep"
		if timer != nil {
			when = "daily and after a restart (lmice-tools timer)"
		}
		lastRes := ""
		if failed {
			lastRes = "failed"
		} else if last != nil {
			lastRes = "ok"
		}
		detail := ""
		if reached != nil && !*reached {
			detail = dev.Name + " not reached"
		} else if timer == nil {
			detail = "no update timer on this device"
		}
		r.flows = append(r.flows, Flow{
			ID:                 "release:" + dev.Name,
			Kind:               "release",
			From:               flowsForgejo,
			To:                 dev.Name,
			Bidirectional:      false,
			Title:              "Tool updates on " + dev.Name,
			What:               fmt.Sprintf("%d tool(s) from the fleet file", len(dev.Tools)),
			Items:              items,
			How:                "the newest release is checked against its signature and checksum, unpacked next to the old one (three kept), relinked and restarted; tools without releases are built from their checkout",
			Why:                "every device runs the same, current build",
			When:               when,
			Scheduled:          timer != nil,
			Command:            "lmice tools --device " + dev.Name,
			LastRunUnixSeconds: last,
			LastResult:         lastRes,
			State:              state,
			Detail:             detail,
		})
	}
}

func (r *flowsRun) vaultFlows() {
	if remote := flowsVaultRemoteFunc(); remote != "" {
		r.notes = append(r.notes, fmt.Sprintf("the vault is on %s; run lmice flows there to see where its secrets are copied", remote))
		return
	}
	report, err := flowsVaultListFunc()
	if err != nil {
		r.notes = append(r.notes, "vault: "+err.Error())
		return
	}
	byDevice := map[string][]FlowItem{}
	for _, entry := range report.Entries {
		for _, target := range entry.Targets {
			byDevice[target.Device] = append(byDevice[target.Device], FlowItem{
				Path:   target.File,
				Detail: fmt.Sprintf("%s from %s/%s", target.Key, entry.Vault, entry.Name),
			})
		}
	}
	devices := make([]string, 0, len(byDevice))
	for dev := range byDevice {
		devices = append(devices, dev)
	}
	sort.Strings(devices)
	for _, dev := range devices {
		items := byDevice[dev]
		r.flows = append(r.flows, Flow{
			ID:                 "vault:" + dev,
			Kind:               "vault",
			From:               r.here,
			To:                 dev,
			Bidirectional:      false,
			Title:              "Secrets copied to " + dev,
			What:               fmt.Sprintf("%d secret(s) written into settings files", len(items)),
			Items:              items,
			How:                "the vault rewrites the KEY=value line in each file over SSH (and restarts what uses it); names only here, never values",
			Why:                "programs that read a .env file get the current secret after a rotation",
			When:               "by hand: lmice vault push, lmice vault rotate",
			Scheduled:          false,
			Command:            "lmice vault",
			LastRunUnixSeconds: nil,
			LastResult:         "",
			State:              "manual",
			Detail:             "",
		})
	}
}

func (r *flowsRun) report(endpoints []FlowEndpoint) FlowsReport {
	if endpoints == nil {
		endpoints = []FlowEndpoint{}
	}
	keys := make([]outsideKey, 0, len(r.outside))
	for k := range r.outside {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.name != b.name {
			return a.name < b.name
		}
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.label != b.label {
			return a.label < b.label
		}
		return a.host < b.host
	})
	for _, k := range keys {
		endpoints = append(endpoints, FlowEndpoint{
			Name:   k.name,
			Kind:   k.kind,
			Label:  k.label,
			Host:   k.host,
			Online: nil,
		})
	}
	notes := append([]string{}, r.notes...)
	offline := []string{}
	for _, ep := range endpoints {
		if ep.Online != nil && !*ep.Online {
			offline = append(offline, ep.Name)
		}
	}
	if len(offline) > 0 {
		notes = append(notes, "not reached, so their side is unknown: "+strings.Join(offline, ", "))
	}
	notes = append(notes, "nothing else moves data between devices on its own: what is not listed here stays where it is")
	flows := r.flows
	if flows == nil {
		flows = []Flow{}
	}
	return FlowsReport{
		SchemaVersion:         flowsSchema,
		ObservedAtUnixSeconds: r.now,
		Device:                r.here,
		Endpoints:             endpoints,
		Flows:                 flows,
		Notes:                 notes,
	}
}

func flowsDeviceEndpoints(machines []Machine, probes map[string]flowProbe, declared []fleetfile.Device) []FlowEndpoint {
	endpoints := make([]FlowEndpoint, 0, len(machines))
	for _, m := range machines {
		probe, hasProbe := probes[m.ID]
		label := ""
		for _, d := range declared {
			if d.Name == m.ID {
				label = d.Does
				break
			}
		}
		osName := ""
		if m.Windows {
			osName = "windows"
		} else if hasProbe {
			switch probe.os {
			case "Linux":
				osName = "linux"
			case "Darwin":
				osName = "macos"
			}
		}
		var online *bool
		if hasProbe {
			online = probe.reached
		}
		endpoints = append(endpoints, FlowEndpoint{
			Name:   m.ID,
			Kind:   "device",
			Label:  label,
			OS:     osName,
			Online: online,
		})
	}
	return endpoints
}

func flowsCollect(config string) (FlowsReport, error) {
	here := platform.DeviceName("")
	now := flowsNowFunc()
	var fleet fleetfile.Fleet
	var declared []fleetfile.Device
	if loaded, err := loadFleetFile(); err == nil {
		fleet = loaded.File.Fleet
		declared = loaded.File.Device
	}
	if fleet.BackupPattern == "" {
		fleet.BackupPattern = fleetfile.DefaultBackupPattern
	}
	hub := strings.TrimSpace(os.Getenv("LMICE_RELEASE_HOST"))
	if hub == "" {
		hub = fleet.ReleaseHost
	}

	var machines []Machine
	if inv, err := readFleetInventory(config); err == nil {
		if inv.ThisDevice != "" {
			here = inv.ThisDevice
		}
		for _, lm := range inv.Machines {
			if lm.Kind == "device" {
				machines = append(machines, lm.machine())
			}
		}
	}
	// Check data boundary for this device over SSH.
	if overSSH() {
		if dataMarkedHere() {
			return FlowsReport{}, errors.New(dataRefusal(dataShows, "flows", here, true))
		}
		for _, m := range machines {
			if m.ID == here && m.Data == dataLocal {
				return FlowsReport{}, errors.New(dataRefusal(dataShows, "flows", here, true))
			}
		}
	}

	script := flowsProbeScript(fleet.Backups, fleet.BackupPattern)
	probes := flowsProbeAll(machines, here, script)
	endpoints := flowsDeviceEndpoints(machines, probes, declared)

	run := flowsRun{
		config:   config,
		here:     here,
		now:      now,
		hub:      hub,
		fleet:    fleet,
		declared: declared,
		probes:   probes,
		outside:  map[outsideKey]bool{},
		flows:    []Flow{},
		notes:    []string{},
	}
	run.syncFlows()
	run.checkoutFlows()
	servers, _ := fleetfile.Servers(fleetHome())
	run.backupPullFlows(servers)
	run.serverJobFlows(servers)
	run.nightlyBackupFlow()
	run.githubCopyFlow()
	run.fleetCaptureFlow()
	run.releaseFlows()
	run.vaultFlows()
	return run.report(endpoints), nil
}

func textFlows(r FlowsReport) string {
	now := r.ObservedAtUnixSeconds
	var b strings.Builder
	fmt.Fprintf(&b, "What moves between devices (seen from %s): %d flow(s)\n", r.Device, len(r.Flows))
	for _, flow := range r.Flows {
		arrow := "->"
		if flow.Bidirectional {
			arrow = "<->"
		}
		route := fmt.Sprintf("%s %s %s", flow.From, arrow, flow.To)
		if flow.From == flow.To {
			route = "on " + flow.From
		}
		fmt.Fprintf(&b, "\n%s  [%s]\n  %s: %s\n  how:  %s\n  why:  %s\n  when: %s; %s\n",
			flow.Title, flow.State, route, flow.What, flow.How, flow.Why, flow.When,
			flowsRanWords(flow.LastRunUnixSeconds, now))
		for _, item := range flow.Items {
			if item.Detail == "" {
				fmt.Fprintf(&b, "    %s\n", item.Path)
			} else {
				fmt.Fprintf(&b, "    %s  %s\n", item.Path, item.Detail)
			}
		}
		if flow.Detail != "" {
			fmt.Fprintf(&b, "  %s\n", flow.Detail)
		}
		fmt.Fprintf(&b, "  see: %s\n", flow.Command)
	}
	for _, note := range r.Notes {
		fmt.Fprintf(&b, "\nnote: %s", note)
	}
	b.WriteByte('\n')
	return b.String()
}

func runFlows(opts cli.Options, out io.Writer) error {
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice flows reads all flows and takes no -d/--device or --fleet")
	}
	report, err := flowsCollect(opts.Config)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = io.WriteString(out, textFlows(report))
	return err
}
