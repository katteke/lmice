package gui

import (
	"strings"
	"testing"
)

// lmice fleet rename from the devices page: fixed words, a new name as
// lmice takes it, why one line, and the panel with its plan and the change
// asked first.
func TestTheRenamePanelRunsFixedWords(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "fleet-rename", ID: "desktop-x1", A: "desk", B: " a clearer name "})
	if err != nil || !changes || strings.Join(args, " ") != "--yes fleet rename desktop-x1 desk --why a clearer name --format json" {
		t.Fatalf("rename: %v %v %v", args, changes, err)
	}
	args, _, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "fleet-rename", ID: "box", A: "desk"})
	if err != nil || strings.Join(args, " ") != "--yes fleet rename box desk --format json" {
		t.Fatalf("without why: %v %v", args, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "fleet-rename", ID: "box"},
		{Kind: "fleet-rename", ID: "--yes", A: "desk"},
		{Kind: "fleet-rename", ID: "box", A: "Desk"},
		{Kind: "fleet-rename", ID: "box", A: "-y"},
		{Kind: "fleet-rename", ID: "box", A: "a-name-far-too-long"},
		{Kind: "fleet-rename", ID: "box", A: "desk", B: "two\nlines"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	for _, want := range []string{`["rename", "Rename a device"]`, "loadRename();", `kind: "fleet-rename", id: n.from, a: n.to, b: why`, "/v1/linuxmice/rename-plan?device=", "askConfirm(`lmice fleet rename ${n.from} ${n.to}"} {
		if !strings.Contains(fleetHTML, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}
