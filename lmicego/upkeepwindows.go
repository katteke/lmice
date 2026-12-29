// lmice upkeep on lmice.exe: the routine care of the PC it runs on, in one
// command, as the Linux lmice's upkeep (upkeep.go)
// for a device: health read and reported (never acted on), lmice.exe built
// again from its checkout when that has moved on and holds no changes not
// committed (lmice tools), and the rebuildable build output and caches
// unused for 14 days removed (lmice clean); it says what it would do, asks
// once, then does it. A hold, or a call (inCallHold), keeps the changes off.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"strings"
)

// upkeepCleanDays is what upkeep cleans: unused this long.
const upkeepCleanDays = 14

// cmdUpkeep is `lmice upkeep` in the command table (main.go): its help and how it runs.
func runUpkeepWindows(opts cli.Options, out io.Writer) (err error) {
	if !platform.NativeWindows {
		return cli.UsageError("lmice upkeep here is the Linux lmice's; lmice.exe keeps this Windows PC")
	}
	this := platform.DeviceName("")
	if opts.Fleet || len(opts.Devices) > 1 || len(opts.Rest) > 0 || (len(opts.Devices) == 1 && !strings.EqualFold(opts.Devices[0], this)) {
		return cli.UsageError(fmt.Sprintf("lmice upkeep on %s keeps this PC alone, and takes no words", platform.GoOnlyName()))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	var b strings.Builder
	// Health: reported, never acted on.
	health := "not read"
	devHealth := upkeepHealth{Device: this, Status: "unknown", Detail: "not read", OS: "windows", Findings: []upkeepFinding{}}
	if raw, err := attentionRun([]string{"health"}); err == nil {
		var h HealthReport
		if json.Unmarshal(raw, &h) == nil {
			health = h.Status + ": " + h.Detail
			devHealth.Status = h.Status
			devHealth.Detail = h.Detail
			for _, f := range h.Findings {
				devHealth.Findings = append(devHealth.Findings, upkeepFinding{Severity: f.Severity, Code: f.Code, Detail: f.Detail, Fix: f.Fix})
			}
		}
	}
	fmt.Fprintf(&b, "%s upkeep\n  health: %s\n", this, health)
	dev := DeviceUpkeep{
		Device:        this,
		Reachable:     true,
		Health:        devHealth,
		Updates:       []string{},
		Held:          []string{},
		UpdateResults: []upkeepToolUpdate{},
		AppUpdates:    []upkeepApp{},
		AppResults:    []upkeepAppResult{},
	}
	// lmice.exe: built again when its checkout moved on, cleanly.
	tool := lmiceExeState(home)
	rebuild := tool.State == "outdated" && tool.UncommittedChanges == 0 && tool.Repo != ""
	switch {
	case rebuild:
		fmt.Fprintf(&b, "  lmice: %d commit(s) newer in %s: build and install it\n", tool.NewerCommits, tool.Repo)
		dev.Updates = append(dev.Updates, "lmice")
	case tool.State == "outdated":
		fmt.Fprintf(&b, "  lmice: outdated, left for a person (%d file(s) not committed in %s)\n", tool.UncommittedChanges, tool.Repo)
		dev.Held = append(dev.Held, fmt.Sprintf("lmice: %d file(s) not committed in %s", tool.UncommittedChanges, tool.Repo))
	default:
		fmt.Fprintf(&b, "  lmice: %s\n", tool.State)
	}
	// What clean finds unused for 14 days (upkeep's kinds only: never agent
	// worktrees, which upkeep neither plans nor asks to remove).
	plan, planErr := cleanPlan(Machine{ID: this, Windows: true}, this, upkeepCleanDays, upkeepKinds)
	switch {
	case planErr != nil:
		fmt.Fprintf(&b, "  clean: not planned (%v)\n", planErr)
		dev.Held = append(dev.Held, fmt.Sprintf("clean: %v", planErr))
	case len(plan.Planned) == 0:
		fmt.Fprintf(&b, "  clean: nothing unused for %d+ days\n", upkeepCleanDays)
	default:
		var kib uint64
		for _, e := range plan.Planned {
			kib += e.KiB
		}
		dev.ReclaimableKiB = kib
		dev.ReclaimableFolders = uint64(len(plan.Planned))
		fmt.Fprintf(&b, "  clean: %d folder(s), %s, unused for %d+ days\n", len(plan.Planned), humanKiB(kib), upkeepCleanDays)
	}
	work := rebuild || planErr == nil && len(plan.Planned) > 0
	// Read-only JSON status/plan query (e.g. GUI `#upkeep` calling
	// `lmice upkeep --format json`): return the planned upkeep report with
	// exit 0 instead of blocking on interactive approval.
	if opts.JSON && (!opts.Yes || opts.DryRun) {
		if why := heldNow(this); why != "" {
			dev.Held = append(dev.Held, "held: "+why)
		}
		return cli.WriteJSON(out, UpkeepReport{SchemaVersion: upkeepSchema, Executed: false, Devices: []DeviceUpkeep{dev}})
	}
	if !opts.JSON {
		fmt.Fprint(out, b.String())
	}
	if !work {
		if opts.JSON {
			return cli.WriteJSON(out, UpkeepReport{SchemaVersion: upkeepSchema, Executed: false, Devices: []DeviceUpkeep{dev}})
		}
		fmt.Fprintln(out, "Nothing to do.")
		return nil
	}
	if why := heldNow(this); why != "" && !opts.DryRun {
		if opts.JSON {
			dev.Held = append(dev.Held, "held: "+why)
			return cli.WriteJSON(out, UpkeepReport{SchemaVersion: upkeepSchema, Executed: false, Devices: []DeviceUpkeep{dev}})
		}
		fmt.Fprintf(out, "held: %s; nothing changed.\n", why)
		return nil
	}
	var parts []string
	if rebuild {
		parts = append(parts, "build lmice.exe from "+tool.Repo+" and install it")
	}
	if planErr == nil && len(plan.Planned) > 0 {
		parts = append(parts, fmt.Sprintf("remove %d folder(s) of build output and caches unused for %d+ days", len(plan.Planned), upkeepCleanDays))
	}
	question := fmt.Sprintf("On %s: %s?", this, strings.Join(parts, "; "))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("upkeep", question, err) }()
	var failed []string
	if planErr == nil && len(plan.Planned) > 0 {
		if err := removeWindows(&plan); err != nil {
			failed = append(failed, "clean: "+err.Error())
		} else {
			if !opts.JSON {
				fmt.Fprintf(out, "Cleaned %d folder(s), %s freed.\n", len(plan.Removed), humanKiB(plan.FreedKiB))
			}
			dev.CleanResult = &upkeepClean{
				SchemaVersion: cleanSchema,
				Device:        this,
				Executed:      true,
				MinAgeDays:    upkeepCleanDays,
				Planned:       []upkeepCleanEntry{},
				Removed:       plan.Removed,
				Skipped:       plan.Skipped,
				Failed:        plan.Failed,
				FreedKiB:      plan.FreedKiB,
			}
		}
	}
	if rebuild {
		var buildOut strings.Builder
		targetOut := out
		if opts.JSON {
			targetOut = &buildOut
		}
		uerr := windowsUpdateFromSource(cli.Options{Yes: true}, home, tool.Repo, targetOut)
		ok := uerr == nil
		dev.UpdateResults = append(dev.UpdateResults, upkeepToolUpdate{
			SchemaVersion: windowsUpdateSchema,
			Device:        this,
			Tool:          "lmice",
			Executed:      true,
			Success:       &ok,
			Output:        strings.TrimSpace(buildOut.String()),
		})
		if uerr != nil {
			failed = append(failed, "lmice: "+uerr.Error())
		}
	}
	if opts.JSON {
		if werr := cli.WriteJSON(out, UpkeepReport{SchemaVersion: upkeepSchema, Executed: true, Devices: []DeviceUpkeep{dev}}); werr != nil {
			return werr
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%s", strings.Join(failed, "; "))
	}
	return nil
}
