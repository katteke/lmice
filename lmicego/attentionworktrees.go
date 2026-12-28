// Attention's agent-worktree reader on lmice.exe: an agent worktree that
// holds uncommitted work nobody touched for an hour is an item. A coding
// agent lives inside its app's process; when the app restarts or its API
// fails, the agent is gone and what it did not commit waits in its worktree
// with nobody to finish it (2026-12-08: four agents' work found by hand
// after a restart). lmice space listed those worktrees, but Attention did
// not ask.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"strings"
	"time"
)

// worktreeIdle: uncommitted work unchanged this long has no live agent
// behind it; an agent at work commits at every finished step.
const worktreeIdle = time.Hour

// WorktreesReport is lmice space worktrees' answer.
type WorktreesReport struct {
	Device    string        `json:"device"`
	Worktrees []WorktreeUse `json:"worktrees"`
	NowUnix   uint64        `json:"now_unix_seconds"`
}

// runSpaceWorktrees reads the agent worktrees only (readWorktreeUse), the
// cheap part of lmice space, for Attention.
func runSpaceWorktrees(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	r := WorktreesReport{Device: platform.DeviceName(""), Worktrees: readWorktreeUse(home), NowUnix: uint64(time.Now().Unix())}
	if r.Worktrees == nil {
		r.Worktrees = []WorktreeUse{}
	}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	lines := worktreeUseLines(r.Worktrees, r.NowUnix)
	if len(lines) == 0 {
		lines = []string{"  no agent worktrees"}
	}
	_, err = fmt.Fprintln(out, r.Device+":\n"+strings.Join(lines, "\n"))
	return err
}

// worktreesItems reads lmice space worktrees' answer: each worktree with
// uncommitted work unchanged for worktreeIdle is a warn item of its own.
func worktreesItems(raw []byte) ([]AttentionItem, string, error) {
	var r WorktreesReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	items := []AttentionItem{}
	for _, w := range r.Worktrees {
		if !w.Changes || w.LastChange+uint64(worktreeIdle.Seconds()) > r.NowUnix {
			continue
		}
		branch := w.Branch
		if branch == "" {
			branch = "an unknown branch"
		}
		items = append(items, attentionItem("worktrees", r.Device, "worktree-uncommitted:"+w.Path, "warn",
			fmt.Sprintf("%s: uncommitted work in an agent worktree, last changed %s", r.Device, ago(w.LastChange, r.NowUnix)),
			fmt.Sprintf("%s (%s): the agent that made it is gone; commit it there (a WIP commit) and finish or drop it", w.Path, branch),
			`git -C "`+w.Path+`" status`))
	}
	return items, fmt.Sprintf("%d agent worktree(s), %d with uncommitted work left", len(r.Worktrees), len(items)), nil
}
