package attention

import "testing"

func TestFindingsWithOneFixAreOneItem(t *testing.T) {
	fix := "update Node (winget upgrade --id OpenJS.NodeJS.LTS)"
	items := []Item{
		{ID: "deps:pc1:a", Severity: "warn", Subject: "pc1", Title: "pc1: npm a 1.0 has 2 known vulnerabilities (GHSA-1, GHSA-2)", Detail: "a's", Fix: fix},
		{ID: "tweaks:pc1:x", Severity: "info", Subject: "pc1", Title: "pc1: 7 changes nobody explained", Fix: "say why"},
		{ID: "deps:pc1:b", Severity: "warn", Subject: "pc1", Title: "pc1: npm b 2.0 has 5 known vulnerabilities (GHSA-3, and 1 more (-o json lists them))", Detail: "b's", Fix: fix},
		{ID: "deps:pc1:c", Severity: "warn", Subject: "pc1", Title: "pc1: npm c is old", Fix: "another fix"},
		{ID: "deps:pc1:d", Severity: "critical", Subject: "pc1", Title: "pc1: npm d", Fix: fix},
	}
	got := MergeSameFix(items)
	if len(got) != 4 {
		t.Fatalf("%d items: %+v", len(got), got)
	}
	want := Item{
		ID: "deps:pc1:same-fix-a3a8d9242171", Severity: "warn", Subject: "pc1",
		Title:  "pc1: 2 findings, one answer: npm a 1.0 has 2 known vulnerabilities; npm b 2.0 has 5 known vulnerabilities",
		Detail: "a's | b's", Fix: fix,
	}
	if got[0] != want {
		t.Errorf("merged item\n got: %+v\nwant: %+v", got[0], want)
	}
	if got[1].ID != "tweaks:pc1:x" || got[2].ID != "deps:pc1:c" || got[3].ID != "deps:pc1:d" {
		t.Errorf("non-matching findings moved or merged: %+v", got[1:])
	}
	// The ID depends on the fix, not on which findings remain.
	again := MergeSameFix([]Item{items[0], items[2], {ID: "deps:pc1:e", Severity: "warn", Subject: "pc1", Title: "pc1: npm e", Fix: fix}})
	if again[0].ID != want.ID {
		t.Errorf("ID changed as findings were fixed: got %s, want %s", again[0].ID, want.ID)
	}
}

func TestSameFixRequiresSourceSubjectSeverityAndFix(t *testing.T) {
	items := []Item{
		{ID: "deps:pc1:a", Severity: "warn", Subject: "pc1", Title: "a", Fix: "repair"},
		{ID: "health:pc1:b", Severity: "warn", Subject: "pc1", Title: "b", Fix: "repair"},
		{ID: "deps:pc2:c", Severity: "warn", Subject: "pc2", Title: "c", Fix: "repair"},
		{ID: "deps:pc1:d", Severity: "critical", Subject: "pc1", Title: "d", Fix: "repair"},
		{ID: "deps:pc1:e", Severity: "warn", Subject: "pc1", Title: "e", Fix: "different"},
		{ID: "deps:pc1:f", Severity: "warn", Subject: "pc1", Title: "f"},
	}
	got := MergeSameFix(items)
	if len(got) != len(items) {
		t.Fatalf("non-matching items merged: got %d, want %d", len(got), len(items))
	}
	for i := range items {
		if got[i] != items[i] {
			t.Errorf("item %d changed: got %+v, want %+v", i, got[i], items[i])
		}
	}
}

func TestMergeSameFixKeepsEmptyDetailsAndNestedTitleSuffix(t *testing.T) {
	items := []Item{
		{ID: "deps:pc1:a", Severity: "warn", Subject: "pc1", Title: "npm a (one (nested))", Fix: "repair"},
		{ID: "deps:pc1:b", Severity: "warn", Subject: "pc1", Title: "npm b", Fix: "repair"},
	}
	got := MergeSameFix(items)
	if len(got) != 1 || got[0].Title != "2 findings, one answer: npm a; npm b" || got[0].Detail != "" {
		t.Fatalf("unexpected merged edge case: %+v", got)
	}
	if got[0].ID != "deps:pc1:same-fix-a1a14ff4aab4" {
		t.Errorf("unexpected stable ID %q", got[0].ID)
	}
}

func TestMergeSameFixPreservesMetadata(t *testing.T) {
	stamp := int64(0)
	plain := Item{ID: "deps:pc:a", Subject: "pc", Severity: "warn", Title: "first", Fix: "fix"}
	protected := []Item{
		{Action: &Action{}}, {Network: true}, {Kind: Reminder}, {Repair: true},
		{Since: &stamp}, {Pushed: &stamp}, {Off: &stamp}, {Unchecked: &stamp},
	}
	items := []Item{plain}
	for i := range protected {
		protected[i].ID = "deps:pc:protected"
		protected[i].Subject, protected[i].Severity, protected[i].Fix = plain.Subject, plain.Severity, plain.Fix
		items = append(items, protected[i])
	}
	last := plain
	last.ID, last.Title = "deps:pc:last", "last"
	items = append(items, last)
	got := MergeSameFix(items)
	if len(got) != 1+len(protected) || got[0].Title != "2 findings, one answer: first; last" {
		t.Fatalf("unexpected merge: %+v", got)
	}
	for i, want := range protected {
		if got[i+1] != want {
			t.Errorf("protected item %d changed or moved: %+v", i, got[i+1])
		}
	}
}

func TestMergeSameFixKeepsDangerCodesForFleetSelection(t *testing.T) {
	full := Item{ID: "health:node:disk-full", Subject: "node", Severity: "critical", Fix: "check disk"}
	other := full
	other.ID = "health:node:other"
	got := MergeSameFix([]Item{full, other})
	if len(got) != 2 || got[0] != full || got[1] != other {
		t.Fatalf("server-only danger lost its ID: %+v", got)
	}
	if !Danger(got[0], map[string]bool{"node": true}) || Danger(got[0], nil) {
		t.Fatal("only a server's full disk should trigger an alert")
	}
}
