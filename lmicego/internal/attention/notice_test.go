package attention

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestNoticesSelectionRepeatAndSuppression(t *testing.T) {
	start := int64(100)
	threat := item("malware", "device", "found", "critical", "Threat", "details", "repair")
	threat.Since = &start
	current := map[string]Item{threat.ID: threat}
	danger := func(it Item) bool { return Danger(it, nil) }
	events := []Event{{Kind: "new", ID: threat.ID, Severity: "critical", Title: threat.Title}}
	found, pushed := Notices(events, current, nil, start, danger)
	if len(found) != 1 || found[0].Title != "Threat" || found[0].Body != "details\nFix: repair" || len(pushed) != 1 {
		t.Fatalf("new: %+v %v", found, pushed)
	}
	threat.Pushed = &start
	current[threat.ID] = threat
	if found, _ = Notices(nil, current, current, start+repush-1, danger); len(found) != 0 {
		t.Fatal("early repeat", found)
	}
	found, pushed = Notices(nil, current, current, start+repush, danger)
	if len(found) != 1 || found[0].Title != "Still open 1 day: Threat" || len(pushed) != 1 {
		t.Fatalf("repeat: %+v %v", found, pushed)
	}
	off := start + 1
	threat.Off = &off
	current[threat.ID] = threat
	if found, _ = Notices(nil, current, current, start+2*repush, danger); len(found) != 0 {
		t.Fatal("off", found)
	}
	previous := current
	threat.Off = nil
	current = map[string]Item{threat.ID: threat}
	found, _ = Notices(nil, current, previous, start+2, danger)
	if len(found) != 1 || !strings.HasPrefix(found[0].Title, "Still open") {
		t.Fatal("back", found)
	}
	if found, _ = Notices([]Event{{Kind: "resolved", ID: threat.ID, Severity: "critical"}}, nil, current, start+2*repush, danger); len(found) != 0 {
		t.Fatal("resolved", found)
	}
}

// A short display still records the entire batch so it is not sent again.
func TestNoticeKeepsIDsBeyondDisplayLimit(t *testing.T) {
	const now = 100000
	old := int64(1)
	current := map[string]Item{}
	var changes []Event
	var want []string
	for i := range 15 {
		id := fmt.Sprintf("server:node%d:disk", i)
		current[id] = Item{ID: id, Severity: "critical", Title: id, Since: &old}
		changes = append(changes, Event{ID: id, Severity: "critical", Title: id, Kind: "raised"})
		want = append(want, id)
	}
	found, pushed := Notices(changes, current, nil, now, func(Item) bool { return true })
	if !slices.Equal(pushed, want) || len(found) != 1 {
		t.Fatalf("got %d notices for %v", len(found), pushed)
	}
	notice := found[0]
	if notice.Title != want[0]+" (now critical) and 14 more" ||
		!strings.HasSuffix(notice.Body, "- "+want[12]+" (now critical)\n- and 2 more: lmice attention") {
		t.Fatalf("unexpected notice: %+v", notice)
	}
}

func TestNoticeLimitCountsFindingsNotHeading(t *testing.T) {
	const now = 100000
	old := int64(1)
	for _, freshCount := range []int{12, 13, 14} {
		t.Run(fmt.Sprint(freshCount), func(t *testing.T) {
			current := map[string]Item{}
			var changes []Event
			for i := range freshCount {
				id := fmt.Sprintf("fresh-%02d", i)
				current[id] = Item{ID: id, Severity: "critical", Title: id, Since: &old}
				changes = append(changes, Event{ID: id, Kind: "new", Severity: "critical", Title: id})
			}
			for i := range 2 {
				id := fmt.Sprintf("due-%d", i)
				current[id] = Item{ID: id, Severity: "critical", Title: id, Since: &old}
			}
			notices, pushed := Notices(changes, current, nil, now, func(Item) bool { return true })
			if len(notices) != 1 || len(pushed) != freshCount+2 {
				t.Fatalf("notices or IDs lost: %+v %v", notices, pushed)
			}
			body := notices[0].Body
			if strings.Contains(body, "Still open:") != (freshCount == 12) {
				t.Errorf("heading: %q", body)
			}
			if freshCount == 12 && !strings.Contains(body, "Still open:\n- due-0 (open 1 day)") {
				t.Errorf("first due finding missing: %q", body)
			}
			omitted := freshCount + 2 - 1 - 12
			if !strings.HasSuffix(body, fmt.Sprintf("- and %d more: lmice attention", omitted)) {
				t.Errorf("omitted count: %q", body)
			}
		})
	}
}

func TestNoticeDeduplicatesEligibleEventsAndFillsTitles(t *testing.T) {
	old := int64(1)
	current := map[string]Item{
		"a": {ID: "a", Severity: "critical", Title: "Current title", Since: &old},
		"b": {ID: "b", Severity: "critical", Since: &old},
		"c": {ID: "c", Severity: "critical", Title: "Due title", Since: &old},
	}
	changes := []Event{
		{ID: "a", Kind: "resolved", Severity: "critical", Title: "ignored"},
		{ID: "a", Kind: "raised", Severity: "critical"},
		{ID: "a", Kind: "new", Severity: "critical", Title: "duplicate"},
		{ID: "b", Kind: "new", Severity: "critical"},
		{ID: "b", Kind: "raised", Severity: "critical", Title: "duplicate"},
	}
	notices, pushed := Notices(changes, current, nil, 100000, func(Item) bool { return true })
	if !slices.Equal(pushed, []string{"a", "b", "c"}) || len(notices) != 1 {
		t.Fatalf("selection: %+v %v", notices, pushed)
	}
	if notices[0].Title != "Current title (now critical) and 1 more" ||
		!strings.Contains(notices[0].Body, "- Critical finding\nStill open:\n- Due title (open 1 day)") ||
		strings.Contains(notices[0].Body, "duplicate") {
		t.Fatalf("notice: %+v", notices[0])
	}
}

func TestUntitledDangerStillProducesANotice(t *testing.T) {
	it := Item{ID: "server:node:disk", Subject: "node", Severity: "critical"}
	changes := []Event{{ID: it.ID, Kind: "new", Severity: it.Severity}}
	notices, pushed := Notices(changes, map[string]Item{it.ID: it}, nil, 100, func(it Item) bool { return Danger(it, nil) })
	if !slices.Equal(pushed, []string{it.ID}) || len(notices) != 1 || notices[0].Title != "Critical finding" {
		t.Fatalf("untitled danger: %+v %v", notices, pushed)
	}
}

func TestUntitledDueDangerHasATitleInBothSections(t *testing.T) {
	old := int64(1)
	due := Item{ID: "a", Severity: "critical", Since: &old}
	current := map[string]Item{"a": due, "b": {ID: "b", Severity: "critical", Title: "New"}}
	danger := func(Item) bool { return true }
	notices, _ := Notices(nil, current, nil, old+repush, danger)
	if len(notices) != 1 || notices[0].Title != "Still open 1 day: Critical finding" {
		t.Fatalf("due alone: %+v", notices)
	}
	fresh := []Event{{ID: "b", Severity: "critical", Kind: "new"}}
	notices, _ = Notices(fresh, current, nil, old+repush, danger)
	if len(notices) != 1 || !strings.HasSuffix(notices[0].Body, "Still open:\n- Critical finding (open 1 day)") {
		t.Fatalf("mixed: %+v", notices)
	}
}
