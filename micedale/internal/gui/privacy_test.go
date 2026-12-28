package gui

import (
	"strings"
	"testing"
)

// The privacy panel: its view (one read for it and the egress panel), the
// fix job's words for the three fixes without root, refused inputs, and the
// panel on the devices page.
func TestThePrivacyPanelReadsAndFixes(t *testing.T) {
	if got := linuxmiceViews["privacy"]; strings.Join(got, " ") != "privacy --fleet --format json" {
		t.Fatalf("view: %v", got)
	}
	for _, what := range []string{"agents", "brew", "env"} {
		plan, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "privacy-fix-plan", ID: what, Device: "macbox"})
		if err != nil || changes || strings.Join(plan, " ") != "--dry-run privacy fix "+what+" --device macbox --format json" {
			t.Fatalf("plan %s: %v %v %v", what, plan, changes, err)
		}
		args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "privacy-fix", ID: what, Device: "macbox"})
		if err != nil || !changes || strings.Join(args, " ") != "--yes privacy fix "+what+" --device macbox --format json" {
			t.Fatalf("%s: %v %v %v", what, args, changes, err)
		}
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "privacy-fix", ID: "agents"},
		{Kind: "privacy-fix-plan", ID: "agents", Device: "--fleet"},
		{Kind: "privacy-fix-plan", ID: "other", Device: "box"},
		{Kind: "privacy-fix", ID: "agents", Device: "-y"},
		{Kind: "privacy-fix", ID: "agents", Device: "box;id"},
		{Kind: "privacy-fix", ID: "tailscale", Device: "box"},
		{Kind: "privacy-fix", ID: "", Device: "box"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	for _, want := range []string{`["privacy", "Privacy"]`, "loadPrivacy();", "privacy fix (agents|brew|env) ", "/v1/linuxmice/privacy", `kind: "privacy-fix", id: what, device`, "(root: yours)"} {
		if !strings.Contains(fleetHTML, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// The page samples the devices once: the egress panel has no read of
	// its own (a watch's report, egress-report, samples nothing).
	for _, end := range []string{"?", "`", `"`, "${"} {
		if strings.Contains(fleetHTML, "/v1/linuxmice/egress"+end) {
			t.Error("the egress panel reads its own view again (the devices sampled twice)")
		}
	}
}
