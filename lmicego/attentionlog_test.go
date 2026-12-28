package main

import (
	"encoding/json"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// attentionBook writes a logbook with the given lines into a temporary home.
func attentionBook(t *testing.T, lines ...string) {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	path := filepath.Join(home, attentionLogFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if lines != nil {
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func attentionLine(at time.Time, kind, id, severity, title string) string {
	line, _ := json.Marshal(attentionEvent{At: at.Unix(), Kind: kind, ID: id, Severity: severity, Title: title})
	return string(line)
}

func TestTheLogbookKeepsWhatItIsAskedFor(t *testing.T) {
	now := time.Now()
	attentionBook(t,
		attentionLine(now.Add(-40*24*time.Hour), "new", "health:sparebox:disk", "warn", "sparebox: disk filling"),
		attentionLine(now.Add(-2*time.Hour), "new", "health:macbox:os-updates", "warn", "macbox: os updates"),
		"not json",
		attentionLine(now.Add(-1*time.Hour), "new", "cve:x:homeserver", "critical", "homeserver: a critical flaw"),
		attentionLine(now.Add(-30*time.Minute), "resolved", "health:macbox:os-updates", "warn", "macbox: os updates"),
		attentionLine(now.Add(-10*time.Minute), "new", "steps:macbox:signing", "info", "Keep macbox's permissions"),
	)
	var out strings.Builder
	if err := runAttention(cli.Options{Rest: []string{"log"}}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	// The last 7 days by default, oldest first; the broken line skipped.
	if !strings.Contains(text, "4 of 5 entries") || strings.Contains(text, "sparebox: disk") || strings.Index(text, "appeared  warn") > strings.Index(text, "resolved  warn") {
		t.Fatalf("%s", text)
	}
	// A device's name, warnings and above, everything.
	out.Reset()
	if err := runAttention(cli.Options{JSON: true, Rest: []string{"log", "MACBOX", "--severity", "warn", "--since", "all"}}, &out); err != nil {
		t.Fatal(err)
	}
	var r attentionLogReport
	if err := json.Unmarshal([]byte(out.String()), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 2 || r.Events[0].Kind != "new" || r.Events[1].Kind != "resolved" || r.Total != 5 || r.Begins != now.Add(-40*24*time.Hour).Unix() {
		t.Fatalf("%+v", r)
	}
	out.Reset()
	if err := runAttention(cli.Options{Rest: []string{"log", "--severity", "critical"}}, &out); err != nil || !strings.Contains(out.String(), "1 of 5 entries") {
		t.Fatalf("%v %s", err, out.String())
	}
}

func TestAnEmptyLogbookSaysWhatWritesIt(t *testing.T) {
	attentionBook(t)
	var out strings.Builder
	if err := runAttention(cli.Options{Rest: []string{"log"}}, &out); err != nil || !strings.Contains(out.String(), "lmice attention schedule on") {
		t.Fatalf("%v %s", err, out.String())
	}
	out.Reset()
	if err := runAttention(cli.Options{JSON: true, Rest: []string{"log"}}, &out); err != nil || !strings.Contains(out.String(), `"events": []`) {
		t.Fatalf("%v %s", err, out.String())
	}
}

func TestTheLogbookRefusesWhatItCannotRead(t *testing.T) {
	attentionBook(t)
	for _, words := range [][]string{
		{},
		{"notify"},
		{"log", "--since", "yesterday"},
		{"log", "--since", "7y"},
		{"log", "--severity", "error"},
		{"log", "--device", "x"},
		{"log", "a", "b"},
		{"log", strings.Repeat("x", 201)},
	} {
		err := runAttention(cli.Options{Rest: words}, &strings.Builder{})
		if _, ok := err.(cli.UsageError); !ok {
			t.Fatalf("%v: %v", words, err)
		}
	}
	if _, ok := runAttention(cli.Options{Devices: []string{"sparebox"}, Rest: []string{"log"}}, &strings.Builder{}).(cli.UsageError); !ok {
		t.Fatal("-d D is not refused")
	}
}

func TestSinceTakesHoursDaysWeeksADateOrAll(t *testing.T) {
	now := time.Date(2026, 11, 12, 13, 0, 0, 0, time.Local)
	for value, want := range map[string]time.Time{
		"12h":        now.Add(-12 * time.Hour),
		"7d":         now.Add(-7 * 24 * time.Hour),
		"2w":         now.Add(-14 * 24 * time.Hour),
		"2026-11-01": time.Date(2026, 11, 1, 0, 0, 0, 0, time.Local),
	} {
		got, err := attentionSince(value, now)
		if err != nil || got != want.Unix() {
			t.Fatalf("%s: %v %v", value, time.Unix(got, 0), err)
		}
	}
	if got, err := attentionSince("all", now); err != nil || got != 0 {
		t.Fatal(fmt.Sprint(got, err))
	}
}
