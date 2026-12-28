package gui

import (
	"strings"
	"testing"
)

// The Tools page reads the pending rolls as a plan (nothing changes) and
// finishes them through a job with --yes, which the page starts.
func TestThePendingRollsViewAndJob(t *testing.T) {
	if got := strings.Join(linuxmiceViews["rollspending"], " "); got != "tools roll --pending --dry-run --format json" {
		t.Fatalf("%q", got)
	}
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "tools-roll-pending"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes --format json tools roll --pending" {
		t.Fatalf("%q %v %v", args, changes, err)
	}
	if !pageReadsView("rollspending") || !pageStartsJob("tools-roll-pending") {
		t.Fatal("the page neither reads the view nor starts the job")
	}
}
