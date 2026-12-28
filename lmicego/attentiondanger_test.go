package main

import (
	"slices"
	"testing"

	"linuxmice/lmicego/internal/attention"
)

// everyCritical is a danger rule for the tests of the notice's shape: each
// critical item counts as danger.
func everyCritical(it AttentionItem) bool { return it.Severity == "critical" }

// Every critical rule intrusion knows is named as danger or as a known
// exception, so a new rule is a decision here, not a silent miss.
func TestEveryCriticalIntrusionRuleIsDecided(t *testing.T) {
	notDanger := []string{"ssh-musl-no-pam"} // a CVE without a known exploit
	for _, r := range slices.Concat(intrusionRules, sshRules, lostRules) {
		if r.Severity != "critical" {
			continue
		}
		if !attention.Danger(attentionItem("intrusion", "device", r.Name, "critical", "", "", ""), nil) && !slices.Contains(notDanger, r.Name) {
			t.Errorf("intrusion's critical rule %s is neither danger nor a known exception", r.Name)
		}
	}
}

// The notice itself: a critical that is no danger is not pushed, new or a
// day old; what is resolved is never pushed.
func TestTheNoticeHoldsDangerAloneAndNoResolution(t *testing.T) {
	const day = 24 * 3600
	danger := func(it AttentionItem) bool { return attention.Danger(it, map[string]bool{}) }
	build := attentionItem("health", "app-vps", "units-failed", "critical", "app-vps: units failed", "failed: app-build.service", "")
	threat := attentionItem("malware", "laptop/malware/x", "found", "critical", "laptop: Eicar in /tmp/x", "", "")
	current := map[string]AttentionItem{build.ID: build}
	changes, state, _ := attentionFleetDiff(nil, nil, current, nil, 1)
	if found, pushed := attention.Notices(changes, state, nil, 1, danger); len(found) != 0 || len(pushed) != 0 {
		t.Fatalf("a failed build was pushed: %+v", found)
	}
	// A day later, still open: no daily repeat either.
	changes, next, _ := attentionFleetDiff(state, nil, current, nil, 1+day)
	if found, _ := attention.Notices(changes, next, state, 1+day, danger); len(found) != 0 {
		t.Fatalf("a failed build was pushed again: %+v", found)
	}
	current[threat.ID] = threat
	changes, after, _ := attentionFleetDiff(next, nil, current, nil, 2+day)
	found, pushed := attention.Notices(changes, after, next, 2+day, danger)
	if len(found) != 1 || found[0].Title != threat.Title || found[0].Priority != "high" || !slices.Equal(pushed, []string{threat.ID}) {
		t.Fatalf("the threat: %+v %v", found, pushed)
	}
	// Both resolved (gone twice): nothing pushed.
	_, _, pending := attentionFleetDiff(after, nil, nil, nil, 3+day)
	resolved, _, _ := attentionFleetDiff(after, pending, nil, nil, 4+day)
	if len(resolved) != 2 || resolved[0].Kind != "resolved" {
		t.Fatal(resolved)
	}
	if found, _ := attention.Notices(resolved, nil, after, 4+day, danger); len(found) != 0 {
		t.Fatalf("a resolution was pushed: %+v", found)
	}
}
