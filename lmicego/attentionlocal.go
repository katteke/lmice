// lmice attention where lmice is its Go part alone (lmice.exe on Windows,
// lmice on macOS): what needs the person on this machine, gathered from the
// readers lmice has here, each run as its own command with -o json, in the
// shape of the Linux lmice's Attention (linuxmice.attention.v1,
// attentionfleet.go), which also reads the fleet,
// servers and deploys and keeps state between runs.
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
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/attention"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const attentionLocalHelp = `lmice attention: what needs you on this machine now, each with the command that fixes it

It gathers what lmice's readers here find: health, intrusion (signs of a
break-in), deps (known flaws in installed packages), eol (runtimes past end
of life), tweaks (changes nobody explained), debloat (items that went back)
changes (a change log edited afterwards) and events (Windows' event log
of the last day: unexpected stops, blue screens, crashes, disk errors, failed
updates), apply (this machine differing from lmice.toml), integrations
(what the health commands of the products lmice works with found), secrets (a key,
an export or a password lying outside the vault), setup (lmice setup save's
copy old, the fleet folder's notes in none), fleets (this machine holding
several fleets nobody said are kept apart on purpose), mcp (an agent's lmice
MCP entry that does not start), pq (a link that is not post-quantum, or a
vault copied off the machine on a classical age key, from lmice ports kex,
read at most daily), hygiene (the git integration's scan of every
checkout as last kept: work left lying around, a remote a repository's rule
forbids, personal data that reached a remote, fetches refused; the scheduled
run scans again when it is an hour old) and, on Windows, windows (security
updates waiting), schedules (lmice's tasks that failed), exposed (a program
listening on the network that the firewall lets in, critical when it is let
in on Public and a Public network is connected now) and agents (a process a
coding agent's shell started that runs over 12 hours, or over 4 once its
agent no longer runs). Exit 4 when something is warn or critical. A fleet
device's lmice has the whole Attention: every device, server, backup and
deploy.

Usage:
  lmice attention [-o json]
  lmice attention log [WORD] [--since 7d] [--severity warn]
  lmice attention schedule on|off -y   (Windows: every 30 minutes, a notification for a new critical item)
  lmice attention notify               (the scheduled run: writes the logbook)
`

// attentionSource reads one command's answer into items and a source line.
type attentionSource struct {
	name    string
	args    []string
	collect func(raw []byte) ([]AttentionItem, string, error)
}

// attentionRun runs a command of this program with -o json, each in a
// process of its own (run keeps its state in the package, so readers run
// side by side in one process would share it), as the Linux Attention runs
// lmice-go's; exit 4 is an answer. A test replaces it.
var attentionRun = func(args []string) ([]byte, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, attentionReaderArgs(args)...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	// A grandchild that kept the pipes open cannot hold Wait past the limit.
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 4 {
		err = nil
	}
	if ctx.Err() != nil {
		return nil, errors.New("no answer within 4 minutes")
	}
	if err != nil {
		if text := strings.TrimSpace(stderr.String()); text != "" {
			return nil, errors.New(text)
		}
		return nil, err
	}
	return out.Bytes(), nil
}

// attentionReaderArgs is a reader's command line: on a machine of several
// fleets it names the fleet Attention runs in, as every command there must
// (fleetword.go), or the reader would be refused.
func attentionReaderArgs(args []string) []string {
	line := append(append([]string{}, args...), "-o", "json")
	if f := chosenFleet; f != nil {
		line = append([]string{f.Name}, line...)
	}
	return line
}

func attentionSources(this string) []attentionSource {
	sources := attentionSourcesAll(this)
	if platform.NativeWindows {
		// What Windows Update has waiting (windowsstatus.go): a security
		// update waiting is an item.
		sources = append(sources, attentionSource{"windows", []string{"windows"}, windowsUpdatesItems})
		// lmice's own tasks: one that failed is an item, since Task
		// Scheduler shows each run as a success (jobrecord.go).
		sources = append(sources, attentionSource{"schedules", []string{"schedules"}, schedulesItems})
		// Listeners the firewall lets in, and what coding agents' shells
		// left running (attentionexposed.go).
		sources = append(sources, windowsAttentionSources()...)
		// The drive's free space over Attention's runs: falling fast is
		// critical at once, with what grew most (spacetrend.go).
		sources = append(sources, attentionSource{"disk-trend", []string{"space", "trend"}, diskTrendItems})
		// lmice.exe behind what is merged into its checkout
		// (attentionupkeep.go).
		sources = append(sources, attentionSource{"upkeep", []string{"tools"}, toolsUpkeepItems})
		// Agent worktrees holding uncommitted work an hour old: the agent
		// that made it is gone (attentionworktrees.go).
		sources = append(sources, attentionSource{"worktrees", []string{"space", "worktrees"}, worktreesItems})
	}
	return sources
}

// schedulesItems reads lmice schedules' answer: each of lmice's tasks whose
// last run failed is a warn item, with the task's command to run by hand.
func schedulesItems(raw []byte) ([]AttentionItem, string, error) {
	var r SchedulesReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	if r.Status == "error" {
		return nil, "", fmt.Errorf("Task Scheduler did not answer: %s", r.Detail)
	}
	var items []AttentionItem
	for _, s := range r.Schedules {
		if !s.On || !strings.HasPrefix(s.LastResult, "failed") {
			continue
		}
		leaf := s.Name[strings.LastIndex(s.Name, `\`)+1:]
		items = append(items, attentionItem("schedules", r.Device, "task-failed:"+leaf, "warn", fmt.Sprintf("%s: lmice's task %s %s at %s", r.Device, s.Name, s.LastResult, s.Last), "", "lmice schedules"))
	}
	// lmice.exe was missing or refused for a while (launcherfailed.go): the
	// tasks did not run then, and Defender may take it again.
	if f := r.LauncherFailed; f != nil {
		items = append(items, attentionItem("schedules", r.Device, "lmice-not-started", "warn",
			fmt.Sprintf("%s: %s", r.Device, launcherFailureText(*f)), f.Exe+" "+f.Args,
			"Windows Security, Protection history: what took lmice.exe and when; lmice schedules shows the tasks' runs since"))
	}
	return items, r.Detail, nil
}

// windowsUpdatesItems reads lmice windows' answer: the security updates
// Windows Update has waiting, one item (its ID the count's subject, so it
// stays one item while they wait). Others (definitions, drivers) Windows
// takes by itself and are not raised.
func windowsUpdatesItems(raw []byte) ([]AttentionItem, string, error) {
	var r WindowsStatus
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	if !r.UpdatesRead {
		why := r.UpdatesError
		if why == "" {
			why = "no answer"
		}
		return nil, "", fmt.Errorf("Windows Update did not answer: %s", why)
	}
	var titles []string
	critical := false
	for _, u := range r.Updates {
		if u.Severity == "" && !slices.Contains(u.Kinds, "Security Updates") {
			continue
		}
		titles = append(titles, u.Title)
		critical = critical || u.Severity == "Critical"
	}
	detail := fmt.Sprintf("%d update(s) waiting, %d of them security", len(r.Updates), len(titles))
	if len(titles) == 0 {
		return nil, detail, nil
	}
	severity := "warn"
	if critical {
		severity = "critical"
	}
	title := fmt.Sprintf("%s: %d security update(s) wait in Windows Update", r.Device, len(titles))
	fix := "Settings, Windows Update, Download and install (on a PC an organization manages, its update schedule installs them; a restart finishes most)"
	return []AttentionItem{attentionItem("windows", r.Device, "security-updates", severity, title, strings.Join(titles, "; "), fix)}, detail, nil
}

func attentionSourcesAll(this string) []attentionSource {
	return []attentionSource{
		{"health", []string{"health"}, func(raw []byte) ([]AttentionItem, string, error) {
			var r HealthReport
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, "", err
			}
			var items []AttentionItem
			for _, f := range r.Findings {
				items = append(items, attentionItem("health", r.Device, f.Code, f.Severity, r.Device+": "+f.Detail, "", f.Fix))
			}
			return items, r.Status + ": " + r.Detail, nil
		}},
		{"intrusion", []string{"intrusion"}, func(raw []byte) ([]AttentionItem, string, error) {
			var r struct {
				Devices []struct {
					Device   string             `json:"device"`
					Status   string             `json:"status"`
					Findings []IntrusionFinding `json:"findings"`
				} `json:"devices"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, "", err
			}
			var items []AttentionItem
			for _, d := range r.Devices {
				for _, f := range d.Findings {
					code := f.Rule
					if f.Key != "" {
						code += ":" + f.Key
					}
					items = append(items, attentionItem("intrusion", d.Device, code, f.Severity, f.Title, f.Detail, f.Fix))
				}
			}
			return items, fmt.Sprintf("%d sign(s) of a break-in", len(items)), nil
		}},
		{"deps", []string{"deps"}, func(raw []byte) ([]AttentionItem, string, error) {
			var r struct {
				Devices []struct {
					Device   string        `json:"device"`
					Findings []DepsFinding `json:"findings"`
				} `json:"devices"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, "", err
			}
			var items []AttentionItem
			for _, d := range r.Devices {
				for _, f := range d.Findings {
					code := strings.Trim(strings.Join([]string{f.Rule, f.Ecosystem, f.Package, f.Version, f.Advisory}, ":"), ":")
					items = append(items, attentionItem("deps", d.Device, code, f.Severity, f.Title, f.Detail, f.Fix))
				}
			}
			return items, fmt.Sprintf("%d finding(s) in installed packages", len(items)), nil
		}},
		{"eol", []string{"eol"}, func(raw []byte) ([]AttentionItem, string, error) {
			var r struct {
				Devices []struct {
					Device   string `json:"device"`
					Status   string `json:"status"`
					Runtimes []struct {
						Name, Version, Where, Cycle, EOL, Status, Note string
						System                                         bool
					} `json:"runtimes"`
				} `json:"devices"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, "", err
			}
			var items []AttentionItem
			for _, d := range r.Devices {
				for _, rt := range d.Runtimes {
					if rt.Status != "end-of-life" || rt.System {
						continue
					}
					place := ""
					if rt.Where != "" {
						place = " (" + rt.Where + ")"
					}
					items = append(items, attentionItem("eol", d.Device+"/"+rt.Name+" "+rt.Version+place, "end-of-life", "warn",
						fmt.Sprintf("%s: %s %s%s is past its end of life", d.Device, rt.Name, rt.Version, place),
						strings.TrimSpace(fmt.Sprintf("its release line %s ended %s. %s", rt.Cycle, rt.EOL, rt.Note)),
						"remove it if nothing uses it, else update it; lmice eol lists the rest"))
				}
			}
			return items, fmt.Sprintf("%d runtime(s) past end of life", len(items)), nil
		}},
		{"tweaks", []string{"tweaks"}, func(raw []byte) ([]AttentionItem, string, error) {
			var r struct {
				Machines []struct {
					Machine     string `json:"machine"`
					Unexplained []struct {
						Kind string `json:"kind"`
						Item string `json:"item"`
					} `json:"unexplained"`
				} `json:"machines"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, "", err
			}
			var items []AttentionItem
			open := 0
			for _, m := range r.Machines {
				if len(m.Unexplained) == 0 {
					continue
				}
				open += len(m.Unexplained)
				var first []string
				for _, u := range m.Unexplained[:min(5, len(m.Unexplained))] {
					first = append(first, u.Kind+" "+u.Item)
				}
				items = append(items, attentionItem("tweaks", m.Machine, "unexplained", "info",
					fmt.Sprintf("%s: %d change(s) from a stock install nobody explained", m.Machine, len(m.Unexplained)),
					"among them: "+strings.Join(first, ", "),
					fmt.Sprintf("say what each is for and why: lmice tweaks lists them, lmice tweaks note NAME -d %s --what ... --why ... --windows KIND:PATTERN -y records one", m.Machine)))
			}
			return items, fmt.Sprintf("%d change(s) nobody explained", open), nil
		}},
		{"debloat", []string{"debloat"}, func(raw []byte) ([]AttentionItem, string, error) {
			var r struct {
				Attention []debloatAttention `json:"attention"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, "", err
			}
			var items []AttentionItem
			for _, a := range r.Attention {
				items = append(items, attentionItem("debloat", a.Subject, a.Code, a.Severity, a.Title, a.Detail, a.Fix))
			}
			return items, fmt.Sprintf("%d debloat item(s) that went back", len(items)), nil
		}},
		{"changes", []string{"changes"}, func(raw []byte) ([]AttentionItem, string, error) {
			var r ChangesReport
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, "", err
			}
			var items []AttentionItem
			for _, d := range r.Devices {
				if d.Status == "broken" {
					items = append(items, attentionItem("changes", d.Device, "chain-broken", "critical",
						d.Device+": its change log was edited or cut afterwards", d.Detail,
						"find who changed "+changes.Path()+" (lmice intrusion); the records before the break are not to be trusted"))
				}
			}
			return items, "the change log's chain checked", nil
		}},
		{"events", []string{"events"}, func(raw []byte) ([]AttentionItem, string, error) {
			var r EventsReport
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, "", err
			}
			var items []AttentionItem
			for _, d := range r.Devices {
				for _, e := range d.Events {
					if !e.Attention {
						continue
					}
					code := e.Rule
					if e.Key != "" {
						code += ":" + e.Key
					}
					items = append(items, attentionItem("events", d.Device, code, e.Severity, e.Title, e.Detail, e.Fix))
				}
			}
			return items, fmt.Sprintf("%d event(s) of the last %d h that need you", len(items), r.Hours), nil
		}},
		{"apply", []string{"apply", "-n"}, applyDriftItems},
		// What the integrations' health commands found here
		// (integrationslocal.go), as on a Linux device.
		{"integrations", []string{"integrations"}, integrationItems},
		{"secrets", []string{"secrets"}, secretsAttentionItems},
		{"setup", []string{"setup", "copy"}, setupCopyItems},
		{"fleets", []string{"gui"}, severalFleetsItems},
		{"mcp", []string{"mcp", "check"}, mcpCheckItems},
		// Links that are not post-quantum, read at most daily (portskexpq.go).
		{"pq", []string{"ports", "kex", "daily"}, pqAttention},
		// The git integration's scan, as last kept (hygiene.go).
		{"hygiene", []string{"checkouts", "hygiene"}, hygieneAttention},
	}
}

// applyDriftItems reads lmice apply's plan: this machine differing from
// lmice.toml for a part apply covers is one item, its fix lmice apply -n;
// with no lmice.toml there is none.
func applyDriftItems(raw []byte) ([]AttentionItem, string, error) {
	var r ApplyReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	if !r.Exists {
		return nil, "no lmice.toml here", nil
	}
	var parts, first []string
	for _, s := range r.Steps {
		if s.Status != applyStatusChange {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", s.Part, len(s.Changes)))
		for _, c := range s.Changes {
			if len(first) < 5 {
				first = append(first, s.Part+": "+c)
			}
		}
	}
	if len(parts) == 0 {
		return nil, "this machine matches lmice.toml", nil
	}
	title := fmt.Sprintf("%s differs from lmice.toml: %s", r.Device, strings.Join(parts, ", "))
	item := attentionItem("apply", r.Device, "drift", "info", title, "among them: "+strings.Join(first, "; "), applyDriftFix)
	return []AttentionItem{item}, fmt.Sprintf("%d part(s) of lmice.toml differ here", len(parts)), nil
}

func runAttentionLocal(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice attention %s is a fleet device's lmice; %s has lmice attention alone, for this machine", opts.Rest[0], platform.GoOnlyName()))
	}
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice attention on %s reads this machine alone", platform.GoOnlyName()))
	}
	report := gatherAttention(attentionSources(platform.DeviceName("")), time.Now())
	// Checked by itself when its task is on (lmice attention schedule).
	report.Scheduled = platform.NativeWindows && taskOn(attentionTaskName)
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintln(out, attentionText(report)); err != nil {
		return err
	}
	if report.Status == "warn" || report.Status == "critical" {
		// cli.ErrFound itself: main says nothing more (no "error:" line), as
		// for every reader that found something.
		return cli.ErrFound
	}
	return nil
}

func gatherAttention(sources []attentionSource, now time.Time) AttentionReport {
	report := AttentionReport{SchemaVersion: attentionSchema, GeneratedAt: now.Unix(), Items: []AttentionItem{}, Groups: []attentionGroup{}, Recent: []attentionEvent{}, Changes: []attentionEvent{}}
	found := make([][]AttentionItem, len(sources))
	report.Sources = make([]AttentionSource, len(sources))
	var wg sync.WaitGroup
	for i, s := range sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw, err := attentionRun(s.args)
			var detail string
			if err == nil {
				found[i], detail, err = s.collect(raw)
			}
			if err != nil {
				report.Sources[i] = AttentionSource{Name: s.name, Status: "error", Detail: err.Error()}
				return
			}
			report.Sources[i] = AttentionSource{Name: s.name, Status: "ok", Detail: detail}
		}()
	}
	wg.Wait()
	for _, items := range found {
		report.Items = append(report.Items, items...)
	}
	report.Items = attention.MergeSameFix(report.Items)
	rank := map[string]int{"critical": 0, "warn": 1, "info": 2}
	sort.SliceStable(report.Items, func(i, j int) bool {
		return rank[report.Items[i].Severity] < rank[report.Items[j].Severity]
	})
	counts := map[string]int{}
	for _, it := range report.Items {
		counts[it.Severity]++
	}
	report.Status = "ok"
	for _, s := range []string{"info", "warn", "critical"} {
		if counts[s] > 0 {
			report.Status = s
		}
	}
	var parts []string
	for _, s := range []string{"critical", "warn", "info"} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	report.Detail = "nothing needs you"
	if len(parts) > 0 {
		report.Detail = strings.Join(parts, ", ")
	}
	return report
}

// attentionText is the Linux lmice's text (text_attention in its setup.rs),
// one line per item.
func attentionText(r AttentionReport) string {
	lines := []string{"Nothing needs you."}
	if len(r.Items) > 0 {
		lines = []string{"Needs you: " + r.Detail}
	}
	for _, it := range r.Items {
		mark := "- "
		switch it.Severity {
		case "critical":
			mark = "!!"
		case "warn":
			mark = "! "
		}
		lines = append(lines, "  "+mark+" "+it.Title)
		if it.Detail != "" {
			lines = append(lines, "       "+it.Detail)
		}
		if it.Fix != "" {
			lines = append(lines, "       fix: "+it.Fix)
		}
	}
	var failed []string
	for _, s := range r.Sources {
		if s.Status != "ok" {
			failed = append(failed, s.Name+" ("+s.Detail+")")
		}
	}
	if len(failed) > 0 {
		lines = append(lines, "  could not check: "+strings.Join(failed, "; "))
	}
	if !r.Scheduled {
		lines = append(lines, "  (not checked automatically: lmice attention schedule on -y)")
	}
	return strings.Join(lines, "\n")
}
