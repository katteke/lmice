// The local git branches of the repositories under ~/Documents (kind
// branch): a branch whose commits are all in the default branch (main, or
// master where there is none), that nothing has checked out and whose tip
// is a day old or more is finished work, and lmice clean removes it with
// git branch -d (never -D), after its worktree's checkout when it had one.
// The change log names its tip, so git branch NAME HASH brings it back.
// A worktree record whose folder is gone (git worktree list marks it
// prunable) still holds its branch: clean prunes such records first (git
// worktree prune, which leaves a locked one), so the branch it held is
// judged in the same run.
// A branch with commits the default branch lacks is never removed: one
// whose tip is 14 days old or more is listed, with its repository, age and
// how many commits it is ahead, for a person to merge or delete.

package main

import (
	"fmt"
	"sort"
	"strings"
)

const (
	// branchMinAgeSeconds: a merged branch whose tip is younger stays (a
	// merge just done, a branch just started from main).
	branchMinAgeSeconds = 86400
	// leftoverBranchDays: an unmerged branch whose tip is this old is
	// listed as left behind.
	leftoverBranchDays = 14
)

// GitBranch is a local branch of a repository under ~/Documents, other than
// its default branch.
type GitBranch struct {
	// Repo is the repository's main checkout, home-relative.
	Repo string `json:"repo"`
	Name string `json:"name"`
	// Tip is the hash of its newest commit; TipTime that commit's time.
	Tip     string `json:"tip"`
	TipTime uint64 `json:"tip_unix_seconds"`
	AgeDays uint64 `json:"age_days"`
	// Merged: its changes are in the default branch (inMain: every commit
	// of it, or a squash merge of them).
	Merged bool `json:"merged"`
	// Ahead is how many commits it has that the default branch lacks.
	Ahead uint64 `json:"ahead"`
	// Default: it is the default branch (main, or master); never listed.
	Default bool `json:"default,omitempty"`
	// Current: the main checkout has it checked out.
	Current bool `json:"current,omitempty"`
	// Worktree: a linked worktree has it checked out; WorktreePath is that
	// worktree when space read it.
	Worktree     bool   `json:"worktree,omitempty"`
	WorktreePath string `json:"worktree_path,omitempty"`
	// StaleWorktree is the record that holds it when that record's folder
	// is gone (a StaleWorktree): it is checked out nowhere once clean
	// prunes the record.
	StaleWorktree string `json:"stale_worktree,omitempty"`
	// Removable: clean removes it (git branch -d), after its worktree's
	// checkout when it has one; Keep says why it stays when it does not.
	Removable bool   `json:"removable"`
	Keep      string `json:"keep,omitempty"`
	// Leftover: not merged and its tip leftoverBranchDays old or more:
	// listed for a person, never removed.
	Leftover bool `json:"leftover,omitempty"`
}

// BranchPlan is a branch clean removes.
type BranchPlan struct {
	Repo    string `json:"repo"`
	Name    string `json:"name"`
	Tip     string `json:"tip"`
	AgeDays uint64 `json:"age_days"`
	// Worktree is the checkout removed before it, when it had one;
	// StaleWorktree the record pruned before it, when its folder was gone.
	Worktree      string `json:"worktree,omitempty"`
	StaleWorktree string `json:"stale_worktree,omitempty"`
	// Restore is the command that brings it back.
	Restore string `json:"restore"`
}

// StaleWorktree is a worktree record git worktree list marks prunable, not
// locked, whose folder is gone: git worktree prune removes it, and only it.
type StaleWorktree struct {
	// Repo is the repository's main checkout, home-relative.
	Repo string `json:"repo"`
	// Path is the folder the record names (absolute; it is gone).
	Path string `json:"path"`
	// Branch is the branch it holds ("" for none).
	Branch string `json:"branch,omitempty"`
}

// parseStale reads a probe's worktree_stale=PATH|BRANCH|REPO.
func parseStale(value string) (StaleWorktree, bool) {
	f := strings.Split(value, "|")
	if len(f) != 3 || !strings.HasPrefix(f[0], "/") || f[2] == "" {
		return StaleWorktree{}, false
	}
	return StaleWorktree{Path: f[0], Branch: f[1], Repo: f[2]}, true
}

// parseBranch reads a probe's branch=TIPTIME|MERGED|AHEAD|FLAGS|HASH|NAME|REPO.
func parseBranch(value string) (GitBranch, bool) {
	f := strings.Split(value, "|")
	if len(f) != 7 || f[5] == "" || f[6] == "" || (f[1] != "0" && f[1] != "1") {
		return GitBranch{}, false
	}
	at, okT := parseUint(f[0])
	ahead, okA := parseUint(f[2])
	if !okT || !okA {
		return GitBranch{}, false
	}
	return GitBranch{Repo: f[6], Name: f[5], Tip: f[4], TipTime: at, Merged: f[1] == "1", Ahead: ahead,
		Default: strings.Contains(f[3], "d"), Current: strings.Contains(f[3], "h"), Worktree: strings.Contains(f[3], "w")}, true
}

// judgeBranches judges each branch at now against the worktrees space
// read: the default branch is left out; one checked out in a worktree goes
// only with that worktree's checkout, or with its record when the record's
// folder is gone (stale).
func judgeBranches(branches []GitBranch, worktrees []AgentWorktree, stale []StaleWorktree, now uint64) []GitBranch {
	var out []GitBranch
	for _, b := range branches {
		if b.Default {
			continue
		}
		b.AgeDays = 0
		if now > b.TipTime {
			b.AgeDays = (now - b.TipTime) / 86400
		}
		var tree *AgentWorktree
		for i := range worktrees {
			if worktrees[i].Branch == b.Name && worktreeMain(worktrees[i]) == b.Repo {
				tree = &worktrees[i]
			}
		}
		if tree != nil {
			b.WorktreePath = tree.Path
		} else if b.Worktree {
			for _, s := range stale {
				if s.Branch == b.Name && s.Repo == b.Repo {
					b.StaleWorktree = s.Path
				}
			}
		}
		b.Keep = branchKeep(b, tree, now)
		b.Removable = b.Keep == ""
		b.Leftover = !b.Merged && b.AgeDays >= leftoverBranchDays
		out = append(out, b)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Repo != out[j].Repo {
			return out[i].Repo < out[j].Repo
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// branchKeep is why a branch stays, or "" when clean may remove it.
func branchKeep(b GitBranch, tree *AgentWorktree, now uint64) string {
	switch {
	case !b.Merged:
		return "commits not in main"
	case b.Current:
		return "checked out in the main checkout"
	case !strings.HasPrefix(b.Repo, "Documents/") || !worktreePathOK(b.Repo):
		return "its repository is not under ~/Documents"
	case !cleanBranch(b.Name) || !isHash(b.Tip):
		return "a name clean does not pass on"
	case b.Worktree && b.StaleWorktree == "" && (tree == nil || !tree.Removable):
		return "checked out in a worktree that stays"
	case b.TipTime+branchMinAgeSeconds > now:
		return "its tip is less than a day old"
	}
	return ""
}

// isHash: a full git object name (SHA-1 or SHA-256), lower-case hex.
func isHash(text string) bool {
	return (len(text) == 40 || len(text) == 64) && onlyBytes(text, func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' })
}

// branchRestore brings a removed branch back at its tip.
func branchRestore(repo, name, tip string) string {
	return fmt.Sprintf("git -C %s branch %s %s", shownPath(repo), name, tip)
}

// planBranches are the branches clean removes: each removable one, one
// checked out in a worktree only when that worktree's checkout is in the
// plan (checkouts by path), and one a stale record holds only when the
// stale records are pruned in the same run (prune).
func planBranches(branches []GitBranch, checkouts map[string]int, prune bool) []BranchPlan {
	var plan []BranchPlan
	for _, b := range branches {
		if !b.Removable {
			continue
		}
		tree, stale := "", ""
		switch {
		case b.StaleWorktree != "":
			if !prune {
				continue
			}
			stale = b.StaleWorktree
		case b.Worktree:
			if _, goes := checkouts[b.WorktreePath]; !goes || b.WorktreePath == "" {
				continue
			}
			tree = b.WorktreePath
		}
		plan = append(plan, BranchPlan{Repo: b.Repo, Name: b.Name, Tip: b.Tip, AgeDays: b.AgeDays, Worktree: tree, StaleWorktree: stale, Restore: branchRestore(b.Repo, b.Name, b.Tip)})
	}
	return plan
}

// leftoverBranches are the branches listed as left behind.
func leftoverBranches(branches []GitBranch) []GitBranch {
	var out []GitBranch
	for _, b := range branches {
		if b.Leftover {
			out = append(out, b)
		}
	}
	return out
}

// pruneScript is clean.sh's loop over the repositories whose stale
// worktree records go (git worktree prune), each REL once, before the
// branches (worktree_prune re-checks each on the device).
func pruneScript(stale []StaleWorktree) (string, error) {
	var list strings.Builder
	seen := map[string]bool{}
	for _, s := range stale {
		if !strings.HasPrefix(s.Repo, "Documents/") || !worktreePathOK(s.Repo) {
			return "", fmt.Errorf("refusing to prune the worktree records of %q", s.Repo)
		}
		if !seen[s.Repo] {
			seen[s.Repo] = true
			list.WriteString(s.Repo + "\n")
		}
	}
	if list.Len() == 0 {
		return "", nil
	}
	return "while IFS= read -r rel; do\n  [ -n \"$rel\" ] || continue\n  worktree_prune \"$rel\"\ndone <<'LINUXMICE_PRUNE'\n" + list.String() + "LINUXMICE_PRUNE\n", nil
}

// staleNames are stale worktree records as text: "PATH of REPO (branch
// NAME)".
func staleNames(list []StaleWorktree) string {
	names := make([]string, len(list))
	for i, s := range list {
		names[i] = fmt.Sprintf("%s of %s", s.Path, shownPath(s.Repo))
		if s.Branch != "" {
			names[i] += " (branch " + s.Branch + ")"
		}
	}
	return strings.Join(names, ", ")
}

// pruneLines are the stale worktree records clean would prune, or pruned,
// in one line.
func pruneLines(r CleanReport, kinds []string) []string {
	if r.Executed {
		if len(r.PrunedWorktrees) == 0 {
			return nil
		}
		return []string{fmt.Sprintf("  pruned %d stale worktree record(s) whose folder was gone (git worktree prune): %s", len(r.PrunedWorktrees), staleNames(r.PrunedWorktrees))}
	}
	if len(r.StaleWorktrees) == 0 {
		return nil
	}
	if len(r.Planned) == 0 && len(r.Checkouts) == 0 && len(r.Branches) == 0 {
		return []string{fmt.Sprintf("%s: would prune %d stale worktree record(s) whose folder is gone (git worktree prune; a locked one stays): %s. Run `%s` to do it.", r.Device, len(r.StaleWorktrees), staleNames(r.StaleWorktrees), cleanCommand(r, kinds))}
	}
	return []string{fmt.Sprintf("  would prune %d stale worktree record(s) whose folder is gone, before the branches (git worktree prune; a locked one stays): %s", len(r.StaleWorktrees), staleNames(r.StaleWorktrees))}
}

// prunedWorktrees names each stale worktree record that went, for the
// change log.
func prunedWorktrees(r CleanReport) string {
	if len(r.PrunedWorktrees) == 0 {
		return ""
	}
	return " Pruned stale worktree records, their folders gone (git worktree prune): " + staleNames(r.PrunedWorktrees) + "."
}

// branchScript is clean.sh's loop over the branches to remove, each
// NAME|HASH|REPO, after the worktree checkouts (branch_remove re-checks
// each on the device).
func branchScript(branches []BranchPlan) (string, error) {
	if len(branches) == 0 {
		return "", nil
	}
	var list strings.Builder
	for _, b := range branches {
		if !cleanBranch(b.Name) || !isHash(b.Tip) || !strings.HasPrefix(b.Repo, "Documents/") || !worktreePathOK(b.Repo) {
			return "", fmt.Errorf("refusing to remove the branch %q of %q", b.Name, b.Repo)
		}
		list.WriteString(b.Name + "|" + b.Tip + "|" + b.Repo + "\n")
	}
	return "while IFS='|' read -r branch tip rel; do\n  [ -n \"$rel\" ] || continue\n  branch_remove \"$branch\" \"$tip\" \"$rel\"\ndone <<'LINUXMICE_BRANCHES'\n" + list.String() + "LINUXMICE_BRANCHES\n", nil
}

// branchesLine is the branches in space's text: how many clean removes,
// and each one left behind (not merged, leftoverBranchDays old or more),
// up to limit of them.
func branchesLine(branches []GitBranch, device string, limit int) []string {
	removable, leftover := 0, leftoverBranches(branches)
	for _, b := range branches {
		if b.Removable {
			removable++
		}
	}
	if removable == 0 && len(leftover) == 0 {
		return nil
	}
	dev := ""
	if device != "" {
		dev = " --device " + device
	}
	line := fmt.Sprintf("git branches: %d other than main", len(branches))
	if removable > 0 {
		line += fmt.Sprintf("; %d merged into main, checked out nowhere (or in a worktree clean removes) and a day old: lmice clean%s removes them with git branch -d", removable, dev)
	}
	lines := []string{line}
	return append(lines, leftoverLines(leftover, limit)...)
}

// leftoverLines list the branches left behind, up to limit (0: all).
func leftoverLines(leftover []GitBranch, limit int) []string {
	if len(leftover) == 0 {
		return nil
	}
	lines := []string{fmt.Sprintf("  %d branch(es) not merged into main for %d+ days, never removed (merge or delete each):", len(leftover), leftoverBranchDays)}
	for i, b := range leftover {
		if limit > 0 && i == limit {
			lines = append(lines, fmt.Sprintf("    … and %d more (-o json lists them)", len(leftover)-limit))
			break
		}
		lines = append(lines, fmt.Sprintf("    %s: %s  (%d days, %d commit(s) ahead)", shownPath(b.Repo), b.Name, b.AgeDays, b.Ahead))
	}
	return lines
}

// branchPlanLines are the branches clean would remove, or removed with the
// command that brings each back.
func branchPlanLines(r CleanReport, kinds []string) []string {
	if !r.Executed {
		if len(r.Branches) == 0 {
			return nil
		}
		head := fmt.Sprintf("  would remove %d merged branch(es) with git branch -d (its changes in main, -D after the same check for a squash merge; checked out nowhere once its worktree goes, tip a day old or more):", len(r.Branches))
		if len(r.Planned) == 0 && len(r.Checkouts) == 0 && len(r.StaleWorktrees) == 0 {
			head = fmt.Sprintf("%s: would remove %d merged branch(es) with git branch -d (its changes in main, -D after the same check for a squash merge; checked out nowhere once its worktree goes, tip a day old or more). Run `%s` to do it.", r.Device, len(r.Branches), cleanCommand(r, kinds))
		}
		lines := []string{head}
		for _, b := range r.Branches {
			after := ""
			if b.Worktree != "" {
				after = ", after its worktree"
			}
			if b.StaleWorktree != "" {
				after = ", after its stale worktree record"
			}
			lines = append(lines, fmt.Sprintf("  %s: %s  (at %s, %d days%s)", shownPath(b.Repo), b.Name, shortHash(b.Tip), b.AgeDays, after))
		}
		return lines
	}
	if len(r.RemovedBranches) == 0 {
		return nil
	}
	lines := []string{fmt.Sprintf("  removed %d merged branch(es); each comes back with its command:", len(r.RemovedBranches))}
	for _, b := range r.RemovedBranches {
		lines = append(lines, "  "+b.Restore)
	}
	return lines
}

// removedBranches names each branch that went with its tip and the
// command that brings it back, for the change log.
func removedBranches(r CleanReport) string {
	if len(r.RemovedBranches) == 0 {
		return ""
	}
	parts := make([]string, len(r.RemovedBranches))
	for i, b := range r.RemovedBranches {
		parts[i] = fmt.Sprintf("%s in %s at %s (back with: %s)", b.Name, shownPath(b.Repo), b.Tip, b.Restore)
	}
	return " Removed merged branches: " + strings.Join(parts, ", ") + "."
}

// shortHash is a hash's first 12 characters.
func shortHash(hash string) string {
	return hash[:min(12, len(hash))]
}
