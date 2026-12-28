package main

// lmice tools prune: the release registry keeps the newest releases of each
// tool and lets go of older ones. Every `lmice tools publish` uploads a new
// version for every target and nothing removed old ones, so a busy release
// host's Forgejo grew by gigabytes a week. A device never needs an old
// release to keep running (lmice tools install keeps its three newest
// versions on the device itself); the registry's older ones are only a
// rollback further back than that, which --keep bounds. publish runs this
// after every release it uploads (crates/lmice/src/features/releases.rs).

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
)

const (
	// pruneKeep is how many releases of each tool stay by default: at a few
	// releases a day, about a week of rollbacks.
	pruneKeep = 20
	// pruneMinKeep: never fewer than a device keeps of its own.
	pruneMinKeep = 3
)

// PruneTool is one tool's releases: what stays and what goes.
type PruneTool struct {
	Tool    string   `json:"tool"`
	Kept    int      `json:"kept"`
	Removed []string `json:"removed"`
	Failed  []string `json:"failed,omitempty"`
}

// PruneReport is lmice tools prune's answer.
type PruneReport struct {
	Keep    int         `json:"keep"`
	Tools   []PruneTool `json:"tools"`
	Changed bool        `json:"changed"`
}

// pruneParse reads [NAME] [--keep N].
func pruneParse(words []string) (tool string, keep int, err error) {
	keep = pruneKeep
	for i := 0; i < len(words); i++ {
		switch w := words[i]; {
		case w == "--keep" && i+1 < len(words):
			i++
			n, cerr := strconv.Atoi(words[i])
			if cerr != nil || n < pruneMinKeep {
				return "", 0, cli.UsageError(fmt.Sprintf("--keep %q: a number, at least %d (a device keeps that many of its own)", words[i], pruneMinKeep))
			}
			keep = n
		case tool == "" && siteProductPattern.MatchString(w):
			tool = w
		default:
			return "", 0, cli.UsageError(fmt.Sprintf("lmice tools prune: unexpected %q (lmice tools prune [NAME] [--keep N] [-n|-y] [-o json])", w))
		}
	}
	return tool, keep, nil
}

// prunePlan sorts each tool's releases newest first (by upload, as lmice
// tools install picks the newest) and names those past the newest keep.
func prunePlan(packages []registryPackage, tool string, keep int) []PruneTool {
	byTool := map[string][]registryPackage{}
	for _, p := range packages {
		if (tool == "" || p.Name == tool) && siteProductPattern.MatchString(p.Name) && siteVersionPattern.MatchString(p.Version) {
			byTool[p.Name] = append(byTool[p.Name], p)
		}
	}
	names := make([]string, 0, len(byTool))
	for name := range byTool {
		names = append(names, name)
	}
	sort.Strings(names)
	plan := []PruneTool{}
	for _, name := range names {
		list := byTool[name]
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Created != list[j].Created {
				return list[i].Created > list[j].Created
			}
			return list[i].Version > list[j].Version
		})
		t := PruneTool{Tool: name, Kept: min(keep, len(list)), Removed: []string{}}
		for _, p := range list[t.Kept:] {
			t.Removed = append(t.Removed, p.Version)
		}
		plan = append(plan, t)
	}
	return plan
}

// deleteVersion removes one version of a tool, every file of it, from the
// Forgejo registry; Forgejo frees the files' space in its daily package
// cleanup.
func (r registry) deleteVersion(tool, version string) error {
	req, err := http.NewRequest(http.MethodDelete, fmt.Sprintf("%s/api/v1/packages/%s/generic/%s/%s", r.url, r.owner, tool, version), nil)
	if err != nil {
		return err
	}
	r.authorize(req)
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("the release registry: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func runReleasePrune(opts cli.Options, words []string, out io.Writer) (err error) {
	tool, keep, err := pruneParse(words)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	reg, err := releaseRegistry(home)
	if err != nil {
		return err
	}
	if reg.github != "" {
		return cli.UsageError("lmice tools prune is for the fleet's Forgejo registry; a GitHub releases repository's old releases are removed on GitHub")
	}
	packages, err := reg.packages(tool)
	if err != nil {
		return err
	}
	plan := prunePlan(packages, tool, keep)
	if tool != "" && len(plan) == 0 {
		return fmt.Errorf("%s has %w: nothing to prune", tool, errNoRelease)
	}
	report := PruneReport{Keep: keep, Tools: plan}
	var goes []string
	total := 0
	for _, t := range plan {
		if len(t.Removed) > 0 {
			goes = append(goes, fmt.Sprintf("%d of %s", len(t.Removed), t.Tool))
			total += len(t.Removed)
		}
	}
	if total == 0 {
		return pruneOutput(opts, out, report)
	}
	question := fmt.Sprintf("Remove %d old release(s) from the release registry (%s), keeping the newest %d of each tool?", total, strings.Join(goes, ", "), keep)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("tools.prune", question, err) }()
	failed := 0
	for i := range report.Tools {
		t := &report.Tools[i]
		var gone []string
		for _, version := range t.Removed {
			if derr := reg.deleteVersion(t.Tool, version); derr != nil {
				t.Failed = append(t.Failed, version+": "+derr.Error())
				failed++
				continue
			}
			gone = append(gone, version)
			report.Changed = true
		}
		t.Removed = append([]string{}, gone...)
	}
	if werr := pruneOutput(opts, out, report); werr != nil {
		return werr
	}
	if failed > 0 {
		return fmt.Errorf("%d release(s) could not be removed (the token may lack the package write scope); the rest were", failed)
	}
	return nil
}

func pruneOutput(opts cli.Options, out io.Writer, r PruneReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	removed := 0
	for _, t := range r.Tools {
		removed += len(t.Removed)
	}
	if removed == 0 && !r.Changed {
		fmt.Fprintf(out, "nothing to remove: every tool has %d release(s) or fewer in the registry\n", r.Keep)
		return nil
	}
	fmt.Fprintf(out, "removed %d old release(s), keeping the newest %d of each tool; Forgejo frees their space in its daily package cleanup\n", removed, r.Keep)
	for _, t := range r.Tools {
		if len(t.Removed) > 0 || len(t.Failed) > 0 {
			fmt.Fprintf(out, "  %-16s %d removed, %d kept\n", t.Tool, len(t.Removed), t.Kept)
		}
		for _, f := range t.Failed {
			fmt.Fprintf(out, "    not removed: %s\n", f)
		}
	}
	return nil
}
