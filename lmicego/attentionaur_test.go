package main

import (
	"errors"
	"strings"
	"testing"
)

// A foreign package is an Attention item of its own at the highest
// severity, named, with what the AUR says of it when the AUR answers and
// just the name when it does not. The AUR is a stand-in.
func TestAForeignPackageIsACriticalItemWithItsAURState(t *testing.T) {
	answers := map[string]string{
		"kept-bin":   `{"type":"multiinfo","results":[{"Name":"kept-bin","Maintainer":"someone","OutOfDate":null,"LastModified":1780000000}]}`,
		"orphan-bin": `{"type":"multiinfo","results":[{"Name":"orphan-bin","Maintainer":null,"OutOfDate":1790000000,"LastModified":1700000000}]}`,
		"gone":       `{"type":"multiinfo","results":[]}`,
	}
	old := aurInfo
	aurInfo = func(name string) ([]byte, error) {
		if a, ok := answers[name]; ok {
			return []byte(a), nil
		}
		return nil, errors.New("offline")
	}
	t.Cleanup(func() { aurInfo = old })
	var findings []attHealthFinding
	for _, name := range []string{"kept-bin", "orphan-bin", "gone", "unread"} {
		f := foreignFinding("box", ForeignPackage{Name: name, Version: "1-1", Explicit: true})
		findings = append(findings, attHealthFinding{Severity: f.Severity, Code: f.Code, Detail: f.Detail, Fix: f.Fix})
	}
	items, _ := attentionHealthReportItems(attHealthFleet{Devices: []attHealthDevice{{Device: "box", Status: "critical", OS: "Linux", Findings: findings}}})
	byID := map[string]AttentionItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	for name, want := range map[string]string{
		"kept-bin":   "in the AUR: maintained by someone, last changed 2026-05-28",
		"orphan-bin": "in the AUR: orphaned (no maintainer: anyone may ask to adopt it), last changed 2023-11-14, flagged out of date",
		"gone":       "not in the AUR under the name gone",
		"unread":     "installed explicitly",
	} {
		it, ok := byID["health:box:foreign-package:"+name]
		if !ok {
			t.Fatalf("no item for %s: %v", name, items)
		}
		if it.Severity != "critical" || it.Title != "box: foreign package "+name {
			t.Fatalf("%s: %s %q", name, it.Severity, it.Title)
		}
		if !strings.Contains(it.Detail, want) || !strings.Contains(it.Fix, "sudo pacman -Rns "+name) {
			t.Fatalf("%s: detail %q fix %q", name, it.Detail, it.Fix)
		}
	}
	if strings.Contains(byID["health:box:foreign-package:unread"].Detail, "in the AUR:") {
		t.Fatal("an unread AUR state is not guessed")
	}
}
