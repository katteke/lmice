package gui

import (
	"strings"
	"testing"
)

// lmice lost from the devices page: the name always goes as --device (a
// device called "found" is never read as the verb), why is one line, and
// the page has the panel with both changes asked first.
func TestTheLostDevicesPanelRunsFixedWords(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "lost", ID: "DESKTOP-X1", A: " at a repair shop "})
	if err != nil || !changes || strings.Join(args, " ") != "--yes lost --device DESKTOP-X1 --why at a repair shop --format json" {
		t.Fatalf("lost: %v %v %v", args, changes, err)
	}
	args, _, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "lost", ID: "found"})
	if err != nil || strings.Join(args, " ") != "--yes lost --device found --format json" {
		t.Fatalf("a device called found: %v %v", args, err)
	}
	args, changes, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "lost-found", ID: "box"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes lost found --device box --format json" {
		t.Fatalf("found: %v %v %v", args, changes, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "lost"},
		{Kind: "lost", ID: "--yes"},
		{Kind: "lost", ID: "a b"},
		{Kind: "lost", ID: "box", A: "two\nlines"},
		{Kind: "lost", ID: "box", A: strings.Repeat("x", 301)},
		{Kind: "lost-found", ID: "-d"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	if got := linuxmiceViews["lost"]; strings.Join(got, " ") != "lost --format json" {
		t.Errorf("the view: %v", got)
	}
	for _, want := range []string{`["lost", "Lost devices"]`, "loadLost();", `kind: "lost", id: name`, `kind: "lost-found", id: name`, "/v1/linuxmice/lost-plan?device=", "askConfirm(`lmice lost ${name}"} {
		if !strings.Contains(fleetHTML, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}
