package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Only uncommitted work an hour old is an item: a merged or clean worktree
// and one an agent touched minutes ago are not.
func TestWorktreesItemsRaiseOnlyIdleUncommittedWork(t *testing.T) {
	now := uint64(1_800_000_000)
	raw, _ := json.Marshal(WorktreesReport{Device: "pc1", NowUnix: now, Worktrees: []WorktreeUse{
		{Path: `C:\r\.claude\worktrees\agent-old`, Branch: "worktree-agent-old", Changes: true, LastChange: now - 2*3600},
		{Path: `C:\r\.claude\worktrees\agent-busy`, Branch: "worktree-agent-busy", Changes: true, LastChange: now - 600},
		{Path: `C:\r\.claude\worktrees\agent-clean`, Merged: true, LastChange: now - 9*3600},
		{Path: `C:\r\.claude\worktrees\agent-unread`, Changes: true, LastChange: now - 5*3600},
	}})
	items, detail, err := worktreesItems(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || detail != "4 agent worktree(s), 2 with uncommitted work left" {
		t.Fatalf("%s: %+v", detail, items)
	}
	first := items[0]
	if first.Severity != "warn" || first.ID != `worktrees:pc1:worktree-uncommitted:C:\r\.claude\worktrees\agent-old` ||
		!strings.Contains(first.Title, "last changed 2 h ago") || !strings.Contains(first.Detail, "(worktree-agent-old)") ||
		first.Fix != `git -C "C:\r\.claude\worktrees\agent-old" status` {
		t.Errorf("%+v", first)
	}
	if !strings.Contains(items[1].Detail, "(an unknown branch)") {
		t.Errorf("a worktree git could not read names no branch: %+v", items[1])
	}
	if _, _, err := worktreesItems([]byte("not json")); err == nil {
		t.Error("a reader's broken answer is an error, not silence")
	}
}
