// lmice upkeep: the routine care every fleet device needs, in one command.
// It reads each device's health, its self-built tools and its rebuildable
// build output, lists what it would do, asks once, and then:
//
//   - updates outdated tools whose checkout has no uncommitted changes (a
//     dirty checkout would build unfinished work, so it is left for a
//     person);
//   - removes build output unused for 14 days, except Python virtualenvs,
//     which can hold packages that are slow or hard to reinstall;
//   - rebuilds catalog applications with a trusted builder when upstream
//     has a newer stable release, then activates them through `lmice app
//     update`, which keeps the previous release and rolls back on a failed
//     health check.
//
// Health findings are reported, never acted on. Each part is this
// program's own command, run as its own process with -o json (health,
// tools, tools update, clean), as Attention runs its readers; lmice.exe
// keeps its own PC (upkeepwindows.go).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const upkeepSchema = "linuxmice.upkeep.v1"

// upkeepKinds is what upkeep cleans: rebuildable build output (never
// virtualenvs), caches unused for 14 days and superseded Codex releases.
var upkeepKinds = []string{"cargo", "cargo-inc", "node", "dart", "flutter", "codex", "npm-cache", "go-cache", "pnpm-store", "uv-cache", "pip-cache"}

// upkeepAppCheck lists installed catalog applications that have a trusted
// builder and asks each builder for the installed and newest upstream
// release ($c is the checkouts' folder).
const upkeepAppCheck = `repo="${LINUXMICE_REPO:-$c/linuxmice}"
for builder in "$repo"/adapters/*/build-release.sh; do
  [ -x "$builder" ] || continue
  [ -f "/usr/share/linuxmice/applications.d/$(basename "$(dirname "$builder")").toml" ] || continue
  echo "builder=$builder"
  "$builder" --check 2>&1 || echo "error=release check failed"
  echo "end"
done`

// How long each part may take: a probe answers within 20 s, a from-source
// build of a catalog application can take ten minutes or more.
const (
	upkeepHealthTime   = 60 * time.Second
	upkeepToolsTime    = 90 * time.Second
	upkeepUpdateTime   = 2 * time.Hour
	upkeepPlanTime     = 11 * time.Minute
	upkeepCleanTime    = 31 * time.Minute
	upkeepAppCheckTime = 60 * time.Second
	upkeepAppBuildTime = 45 * time.Minute
)

// UpkeepReport is lmice upkeep's answer.
type UpkeepReport struct {
	SchemaVersion string         `json:"schema_version"`
	Executed      bool           `json:"executed"`
	Devices       []DeviceUpkeep `json:"devices"`
}

// DeviceUpkeep is one device: what it needs and, once done, how it went.
type DeviceUpkeep struct {
	Device    string       `json:"device"`
	Reachable bool         `json:"reachable"`
	Health    upkeepHealth `json:"health"`
	// Updates are the outdated tools upkeep updates; Held the ones left
	// alone, with the reason.
	Updates []string `json:"updates"`
	Held    []string `json:"held"`
	// What clean removes, in KiB and folders.
	ReclaimableKiB     uint64             `json:"reclaimable_kib"`
	ReclaimableFolders uint64             `json:"reclaimable_folders"`
	UpdateResults      []upkeepToolUpdate `json:"update_results"`
	CleanResult        *upkeepClean       `json:"clean_result"`
	// Catalog applications with a newer upstream release.
	AppUpdates []upkeepApp       `json:"app_updates"`
	AppResults []upkeepAppResult `json:"app_results"`
}

func (d DeviceUpkeep) hasWork() bool {
	return len(d.Updates) > 0 || d.ReclaimableFolders > 0 || len(d.AppUpdates) > 0
}

// upkeepHealth is lmice health's report as upkeep carries it: the fields it
// reads first, then every other field as health wrote it, by name.
type upkeepHealth struct {
	Device         string               `json:"device"`
	Status         string               `json:"status"`
	Detail         string               `json:"detail"`
	OS             string               `json:"os"`
	Lmice          string               `json:"lmice"`
	LmiceCommitted uint64               `json:"lmice_committed"`
	LmiceKeptAside string               `json:"lmice_kept_aside"`
	WSL            bool                 `json:"wsl"`
	TailnetLock    *bool                `json:"tailnet_lock"`
	RebootPending  *upkeepRebootPending `json:"reboot_pending"`
	Findings       []upkeepFinding      `json:"findings"`
	rest           map[string]any
}

type upkeepRebootPending struct {
	Since          string   `json:"since"`
	WaitingSeconds uint64   `json:"waiting_seconds"`
	Packages       []string `json:"packages"`
}

type upkeepFinding struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
}

// upkeepHealthFields are the fields upkeepHealth names.
var upkeepHealthFields = []string{"device", "status", "detail", "os", "lmice", "lmice_committed", "lmice_kept_aside", "wsl", "tailnet_lock", "reboot_pending", "findings"}

func (h *upkeepHealth) UnmarshalJSON(raw []byte) error {
	type plain upkeepHealth
	var known plain
	if err := json.Unmarshal(raw, &known); err != nil {
		return err
	}
	var check struct {
		Findings []struct{ Severity, Code, Detail *string } `json:"findings"`
	}
	if err := json.Unmarshal(raw, &check); err != nil {
		return err
	}
	for _, f := range check.Findings {
		if f.Severity == nil || f.Code == nil || f.Detail == nil {
			return errors.New("a finding without its severity, code or detail")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var all map[string]any
	if err := dec.Decode(&all); err != nil {
		return err
	}
	for _, name := range upkeepHealthFields {
		delete(all, name)
	}
	*h = upkeepHealth(known)
	if h.Findings == nil {
		h.Findings = []upkeepFinding{}
	}
	if h.RebootPending != nil && h.RebootPending.Packages == nil {
		h.RebootPending.Packages = []string{}
	}
	h.rest = all
	return nil
}

// MarshalJSON writes the named fields in their order, then the rest by
// name.
func (h upkeepHealth) MarshalJSON() ([]byte, error) {
	type plain upkeepHealth
	known, err := marshalPlain(plain(h))
	if err != nil {
		return nil, err
	}
	if h.Findings == nil {
		known = bytes.Replace(known, []byte(`"findings":null`), []byte(`"findings":[]`), 1)
	}
	names := make([]string, 0, len(h.rest))
	for name := range h.rest {
		names = append(names, name)
	}
	sort.Strings(names)
	var b bytes.Buffer
	b.Write(known[:len(known)-1])
	for _, name := range names {
		key, _ := marshalPlain(name)
		value, err := marshalPlain(h.rest[name])
		if err != nil {
			return nil, err
		}
		b.WriteByte(',')
		b.Write(key)
		b.WriteByte(':')
		b.Write(value)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// marshalPlain is json.Marshal with < > & kept as they are.
func marshalPlain(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// upkeepTools is what upkeep reads of lmice tools' answer.
type upkeepTools struct {
	Tools []struct {
		Name               *string `json:"name"`
		State              *string `json:"state"`
		Repo               *string `json:"repo"`
		UncommittedChanges *uint64 `json:"uncommitted_changes"`
		Updatable          *bool   `json:"updatable"`
	} `json:"tools"`
}

// upkeepToolUpdate is one tool rebuilt from the device's checkout (lmice
// tools update), the fields it is carried with.
type upkeepToolUpdate struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	Tool          string `json:"tool"`
	Executed      bool   `json:"executed"`
	Script        string `json:"script"`
	Success       *bool  `json:"success"`
	Output        string `json:"output"`
}

// upkeepClean is lmice clean's answer, the fields it is carried with.
type upkeepClean struct {
	SchemaVersion string             `json:"schema_version"`
	Device        string             `json:"device"`
	Executed      bool               `json:"executed"`
	MinAgeDays    uint64             `json:"min_age_days"`
	Planned       []upkeepCleanEntry `json:"planned"`
	Removed       []string           `json:"removed"`
	Skipped       []string           `json:"skipped"`
	Failed        []string           `json:"failed"`
	FreedKiB      uint64             `json:"freed_kib"`
}

type upkeepCleanEntry struct {
	Path                string `json:"path"`
	Kind                string `json:"kind"`
	KiB                 uint64 `json:"kib"`
	LastUsedUnixSeconds uint64 `json:"last_used_unix_seconds"`
	AgeDays             uint64 `json:"age_days"`
	Stale               bool   `json:"stale"`
}

func (c *upkeepClean) UnmarshalJSON(raw []byte) error {
	type plain upkeepClean
	var p plain
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	for _, list := range []*[]string{&p.Removed, &p.Skipped, &p.Failed} {
		if *list == nil {
			*list = []string{}
		}
	}
	if p.Planned == nil {
		p.Planned = []upkeepCleanEntry{}
	}
	*c = upkeepClean(p)
	return nil
}

// upkeepApp is a catalog application with a newer upstream release.
type upkeepApp struct {
	ID        string `json:"id"`
	Installed string `json:"installed"`
	Latest    string `json:"latest"`
	builder   string
}

type upkeepAppResult struct {
	ID      string `json:"id"`
	Success bool   `json:"success"`
	// Detail is the last lines of the build and update output.
	Detail string `json:"detail"`
}

// upkeepPart runs one of this program's commands with -o json and reads
// its answer (a variable for tests): a failure with an error document is
// that error, any other answer is read whatever the exit code.
var upkeepPart = func(args []string, timeout time.Duration) ([]byte, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, args...)
	// By its lmice-go name (health, tools and clean are Go's), as Rust's
	// upkeep asked lmice-go: never handed on to the Rust part and back.
	cmd.Args[0] = "lmice-go"
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("lmice-go %s timed out", strings.Join(args, " "))
	}
	if err != nil {
		var answer struct {
			Error *struct {
				Message *string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(out.Bytes(), &answer) == nil && answer.Error != nil && answer.Error.Message != nil {
			return nil, fmt.Errorf("lmice-go %s: %s", strings.Join(args, " "), *answer.Error.Message)
		}
	}
	if !json.Valid(out.Bytes()) {
		return nil, fmt.Errorf("lmice-go %s: %s: no JSON answer", strings.Join(args, " "), strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

var cmdUpkeep = Command{
	Name:    "upkeep",
	About:   "Routine care for every device (or the ones named): checks health, self-built tools and rebuildable build output, lists what it would do, asks once, then updates outdated tools whose checkout is clean and removes build output unused for 14 days (Python virtualenvs excepted); health findings are reported, never acted on. On lmice.exe this PC's own: lmice.exe built again from its checkout, the build output and caches removed; a hold or a call keeps the changes off",
	Example: "lmice upkeep; lmice upkeep -d server1 -y; lmice upkeep -n",
	Changes: true,
	Data:    dataSettings,
	words:   true,
	options: "Options: -d DEVICE (only this fleet device; repeatable), -n (what it would do), -y, -o json\n",
	run:     runUpkeep,
	Systems: []string{"windows"},
}

// upkeepAsk runs a part and reads its answer into v.
func upkeepAsk(v any, timeout time.Duration, args ...string) error {
	raw, err := upkeepPart(args, timeout)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("lmice-go %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func runUpkeep(opts cli.Options, out io.Writer) error {
	if platform.GoOnly() {
		return runUpkeepWindows(opts, out)
	}
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice upkeep: unexpected %q (usage: lmice upkeep [-d DEVICE]... [-y] [-n] [-o json])", opts.Rest[0]))
	}
	fleet := newToolsFleet(opts.Config)
	emit := func(r UpkeepReport) error {
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err := fmt.Fprintln(out, upkeepReportText(r))
		return err
	}
	if opts.Yes && !opts.DryRun {
		// Approved up front: one run, one report (also for the web page).
		fmt.Fprintln(os.Stderr, "Checking every device and doing the routine work…")
		if err := cli.Approve(opts, "Do these updates and cleanups now?"); err != nil {
			return err
		}
		report, err := upkeep(fleet, opts.Devices, true)
		defer func() { changes.RecordApproved("upkeep", "", err) }()
		if err != nil {
			return err
		}
		return emit(report)
	}
	fmt.Fprintln(os.Stderr, "Checking every device…")
	plan, err := upkeep(fleet, opts.Devices, false)
	if err != nil {
		return err
	}
	if err := emit(plan); err != nil {
		return err
	}
	work := false
	for _, d := range plan.Devices {
		work = work || d.hasWork()
	}
	if !work {
		return nil
	}
	question := "Do these updates and cleanups now?"
	switch err := cli.Approve(opts, question); {
	case errors.Is(err, cli.ErrPlanned):
		return err
	case errors.Is(err, cli.ErrDeclined):
		return cli.Answered{Err: bareError{err}}
	case err != nil:
		return cli.Answered{Err: err}
	}
	fmt.Fprintln(os.Stderr, "Working (builds can take a few minutes)…")
	report, err := upkeep(fleet, opts.Devices, true)
	defer func() { changes.RecordApproved("upkeep", question, err) }()
	if err != nil {
		return err
	}
	return emit(report)
}

// upkeep collects what each device needs (every fleet device, or the ones
// named) and, with execute, also does it.
func upkeep(fleet *toolsFleet, named []string, execute bool) (UpkeepReport, error) {
	devices := named
	if len(devices) == 0 {
		var err error
		if devices, err = fleet.devices(); err != nil {
			return UpkeepReport{}, err
		}
	}
	report := UpkeepReport{SchemaVersion: upkeepSchema, Executed: execute, Devices: make([]DeviceUpkeep, len(devices))}
	var wg sync.WaitGroup
	for i, d := range devices {
		wg.Add(1)
		go func() {
			defer wg.Done()
			report.Devices[i] = upkeepSurvey(fleet, d, execute)
		}()
	}
	wg.Wait()
	return report, nil
}

// upkeepAnswers says whether a device whose health has this status can be
// surveyed further. A Windows PC whose lmice access is off answers only
// "locked", so nothing more can be read or updated there either.
func upkeepAnswers(status string) bool {
	switch status {
	case "offline", "locked", "error", "":
		return false
	}
	return true
}

// upkeepConfig is the --config words for a part, none without one.
func upkeepConfig(config string) []string {
	if config == "" {
		return nil
	}
	return []string{"--config", config}
}

func upkeepSurvey(fleet *toolsFleet, device string, execute bool) DeviceUpkeep {
	result := DeviceUpkeep{Device: device, Updates: []string{}, Held: []string{}, UpdateResults: []upkeepToolUpdate{}, AppUpdates: []upkeepApp{}, AppResults: []upkeepAppResult{}}
	config := upkeepConfig(fleet.config)
	health := upkeepHealth{Findings: []upkeepFinding{}}
	if upkeepAsk(&health, upkeepHealthTime, append(append([]string{"health", "--device", device}, config...), "--format", "json")...) != nil {
		health = upkeepHealth{Findings: []upkeepFinding{}}
	}
	result.Health = health
	result.Reachable = upkeepAnswers(health.Status)
	if !result.Reachable {
		return result
	}
	var tools upkeepTools
	if upkeepAsk(&tools, upkeepToolsTime, append(append([]string{"tools", "--device", device}, config...), "--format", "json")...) == nil {
		upkeepPlanTools(tools, &result)
	}
	// What clean would remove, as clean itself plans it.
	var plan upkeepClean
	if upkeepAsk(&plan, upkeepPlanTime, upkeepCleanArgs(fleet.config, device, false)...) == nil {
		for _, e := range plan.Planned {
			result.ReclaimableKiB += e.KiB
			result.ReclaimableFolders++
		}
	}
	script := "c=" + shellPath(checkoutsSetting()) + "\n" + upkeepAppCheck
	if _, output, miss := fleet.run(device, script, upkeepAppCheckTime); miss != nil {
		result.Held = append(result.Held, "applications: "+miss.detail)
	} else {
		upkeepPlanApps(output, &result)
	}
	if !execute {
		return result
	}
	for _, name := range slicesClone(result.Updates) {
		var r upkeepToolUpdate
		if err := upkeepAskToolUpdate(&r, fleet.config, device, name); err != nil {
			result.Held = append(result.Held, name+": "+err.Error())
		} else {
			result.UpdateResults = append(result.UpdateResults, r)
		}
	}
	for _, app := range slicesClone(result.AppUpdates) {
		result.AppResults = append(result.AppResults, upkeepUpdateApp(fleet, device, app))
	}
	if result.ReclaimableFolders > 0 {
		var done upkeepClean
		if upkeepAsk(&done, upkeepCleanTime, upkeepCleanArgs(fleet.config, device, true)...) == nil {
			result.CleanResult = &done
		}
	}
	return result
}

func slicesClone[T any](s []T) []T { return append([]T(nil), s...) }

// upkeepAskToolUpdate is lmice tools update NAME --yes on the device; an
// answer without one of its fields is no answer.
func upkeepAskToolUpdate(r *upkeepToolUpdate, config, device, name string) error {
	args := append(append([]string{"tools", "update", name, "--yes", "--device", device}, upkeepConfig(config)...), "--format", "json")
	raw, err := upkeepPart(args, upkeepUpdateTime)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return fmt.Errorf("lmice-go %s: %w", strings.Join(args, " "), err)
	}
	for _, name := range []string{"schema_version", "device", "tool", "executed", "script", "output"} {
		if _, ok := fields[name]; !ok {
			return fmt.Errorf("lmice-go %s: missing field `%s`", strings.Join(args, " "), name)
		}
	}
	if err := json.Unmarshal(raw, r); err != nil {
		return fmt.Errorf("lmice-go %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// upkeepCleanArgs are lmice clean's words for one device and upkeep's
// kinds, unused for the default 14 days: planned only, or removed.
func upkeepCleanArgs(config, device string, execute bool) []string {
	args := []string{"clean", "--device", device}
	for _, kind := range upkeepKinds {
		args = append(args, "--kind", kind)
	}
	if execute {
		args = append(args, "--yes")
	} else {
		args = append(args, "--dry-run")
	}
	return append(append(args, upkeepConfig(config)...), "--format", "json")
}

// upkeepPlanTools picks the outdated tools upkeep updates, and says why
// the others are left alone.
func upkeepPlanTools(tools upkeepTools, result *DeviceUpkeep) {
	for _, t := range tools.Tools {
		if t.Name == nil || t.State == nil || t.Repo == nil || t.UncommittedChanges == nil || t.Updatable == nil {
			// lmice tools' answer did not read.
			return
		}
	}
	for _, t := range tools.Tools {
		switch {
		case *t.State != "outdated":
		case !*t.Updatable:
			result.Held = append(result.Held, *t.Name+": no update recipe")
		case *t.UncommittedChanges > 0:
			result.Held = append(result.Held, fmt.Sprintf("%s: %d uncommitted change(s) in %s; commit them, then `lmice tools update %s --device %s`", *t.Name, *t.UncommittedChanges, *t.Repo, *t.Name, result.Device))
		default:
			result.Updates = append(result.Updates, *t.Name)
		}
	}
}

// upkeepPlanApps reads the builders' answers: an application whose
// upstream has a newer release than the one installed.
func upkeepPlanApps(output string, result *DeviceUpkeep) {
	for _, block := range strings.Split(output, "\nend") {
		if !strings.Contains(block, "builder=") {
			continue
		}
		field := func(key string) (string, bool) {
			for _, line := range strings.Split(block, "\n") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(line), key); ok {
					return v, true
				}
			}
			return "", false
		}
		builder, hasBuilder := field("builder=")
		id, hasID := field("id=")
		if !hasBuilder {
			continue
		}
		if !hasID {
			why, _ := field("error=")
			result.Held = append(result.Held, builder+": "+why)
			continue
		}
		installed, _ := field("installed=")
		latest, _ := field("latest=")
		if upkeepNewer(latest, installed) {
			result.AppUpdates = append(result.AppUpdates, upkeepApp{ID: id, Installed: installed, Latest: latest, builder: builder})
		}
	}
}

// upkeepNewer says whether dotted release latest is newer than installed.
// A builder marks an installed release whose overlay (privacy edits)
// changed as X+overlay; that is due for a rebuild at the same upstream
// release.
func upkeepNewer(latest, installed string) bool {
	if base, ok := strings.CutSuffix(installed, "+overlay"); ok {
		return !upkeepNewer(base, latest)
	}
	parse := func(version string) ([]uint64, bool) {
		var parts []uint64
		for _, p := range strings.Split(version, ".") {
			// A leading + is a number's sign, as Rust's u64 reads it.
			if len(p) > 1 && p[0] == '+' {
				p = p[1:]
			}
			n, err := strconv.ParseUint(p, 10, 64)
			if err != nil {
				return nil, false
			}
			parts = append(parts, n)
		}
		return parts, true
	}
	l, lok := parse(latest)
	i, iok := parse(installed)
	switch {
	case lok && iok:
		for k := 0; k < len(l) && k < len(i); k++ {
			if l[k] != i[k] {
				return l[k] > i[k]
			}
		}
		return len(l) > len(i)
	case lok:
		return installed == "none"
	}
	return false
}

// upkeepUpdateApp builds the application's newest release with its
// builder and activates it with the device's lmice app update.
func upkeepUpdateApp(fleet *toolsFleet, device string, app upkeepApp) upkeepAppResult {
	script := "set -eu\n" + shellPath(app.builder) + " stable\n" + attentionFindLmice + "\n[ -n \"$lmice\" ] || { echo 'lmice is not installed there' >&2; exit 127; }\n\"$lmice\" app update " + shellPath(app.ID) + " --yes\n"
	ok, output, miss := fleet.run(device, script, upkeepAppBuildTime)
	if miss != nil {
		ok, output = false, miss.detail
	}
	lines := strings.Split(output, "\n")
	if strings.HasSuffix(output, "\n") || output == "" {
		lines = lines[:len(lines)-1]
	}
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return upkeepAppResult{ID: app.ID, Success: ok, Detail: strings.Join(lines[max(len(lines)-8, 0):], "\n")}
}

// upkeepReportText is the report as text: per device its health, then what
// upkeep would do or did, and what it left alone.
func upkeepReportText(r UpkeepReport) string {
	var lines []string
	for _, d := range r.Devices {
		if !d.Reachable {
			lines = append(lines, fmt.Sprintf("%s: %s (%s)", d.Device, d.Health.Status, d.Health.Detail))
			continue
		}
		lines = append(lines, fmt.Sprintf("%s: health %s - %s", d.Device, d.Health.Status, d.Health.Detail))
		if r.Executed {
			for _, u := range d.UpdateResults {
				state := "FAILED to update"
				if u.Success != nil && *u.Success {
					state = "updated"
				}
				lines = append(lines, "  "+state+" "+u.Tool)
			}
			for _, a := range d.AppResults {
				if a.Success {
					lines = append(lines, "  updated application "+a.ID)
				} else {
					lines = append(lines, fmt.Sprintf("  FAILED to update application %s (the previous release keeps running)\n    %s", a.ID, strings.ReplaceAll(a.Detail, "\n", "\n    ")))
				}
			}
			if c := d.CleanResult; c != nil {
				lines = append(lines, fmt.Sprintf("  removed %d folder(s) of old build output, caches and versions, freed %s", len(c.Removed), humanKiB(c.FreedKiB)))
			}
		} else {
			if len(d.Updates) > 0 {
				lines = append(lines, "  update: "+strings.Join(d.Updates, ", "))
			}
			for _, a := range d.AppUpdates {
				lines = append(lines, fmt.Sprintf("  rebuild application %s %s -> %s (about 10 minutes)", a.ID, a.Installed, a.Latest))
			}
			if d.ReclaimableFolders > 0 {
				lines = append(lines, fmt.Sprintf("  remove %d old folder(s): build output, caches, old versions (%s)", d.ReclaimableFolders, humanKiB(d.ReclaimableKiB)))
			}
			if !d.hasWork() {
				lines = append(lines, "  nothing to do")
			}
		}
		for _, h := range d.Held {
			lines = append(lines, "  left alone: "+h)
		}
	}
	return strings.Join(lines, "\n")
}
