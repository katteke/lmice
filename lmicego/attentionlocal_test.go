package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"strings"
	"testing"
	"time"
)

// lmice.exe's Attention gathers its readers' findings, worst first, says
// which reader it could not ask, and exits 4 when something is warn or
// critical.
func TestAttentionOnWindowsGathersTheReadersFindings(t *testing.T) {
	asWindows(t, "")
	answers := map[string]string{
		"health":    `{"device":"pc","status":"warn","detail":"disk","findings":[{"severity":"warn","code":"disk-full","detail":"C: is 95% full","fix":"lmice space"}]}`,
		"intrusion": `{"devices":[{"device":"pc","findings":[{"rule":"admin-new","severity":"critical","title":"pc: a new administrator","detail":"x","fix":"lmice intrusion known --admin"}]}]}`,
		"deps":      `{"devices":[{"device":"pc","findings":[{"rule":"setting","severity":"warn","title":"pc: npm's ignore-scripts is not set","fix":"npm config set ignore-scripts true"}]}]}`,
		"eol":       `{"devices":[{"device":"pc","status":"ok","runtimes":[{"name":"node","version":"18.0.0","cycle":"18","eol":"2025-04-30","status":"end-of-life"},{"name":"go","version":"1.26.0","status":"ok"}]}]}`,
		"tweaks":    `{"machines":[{"machine":"pc","unexplained":[{"kind":"policy","item":"HKCU\\X"}]}]}`,
		"debloat":   `{"attention":[]}`,
		"events":    `{"hours":24,"devices":[{"device":"pc","status":"ok","events":[{"rule":"bugcheck","count":1,"attention":true,"severity":"critical","title":"pc: a blue screen 1 time(s) in 24 h"},{"rule":"crash","key":"a.exe","count":1,"attention":false}]}]}`,
	}
	old := attentionRun
	t.Cleanup(func() { attentionRun = old })
	attentionRun = func(args []string) ([]byte, error) {
		if args[0] == "changes" {
			return nil, errors.New("no answer within 4 minutes")
		}
		return []byte(answers[args[0]]), nil
	}
	var out bytes.Buffer
	err := run([]string{"attention", "-o", "json"}, &out)
	if err != cli.ErrFound {
		t.Fatalf("exit %d: %v", cli.ExitCode(err), err)
	}
	var r AttentionReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err, out.String())
	}
	if r.SchemaVersion != attentionSchema || r.Status != "critical" || r.Detail != "2 critical, 3 warn, 1 info" || len(r.Items) != 6 {
		t.Fatalf("%+v", r)
	}
	if r.Items[0].ID != "intrusion:pc:admin-new" || r.Items[len(r.Items)-1].ID != "tweaks:pc:unexplained" {
		t.Fatalf("not worst first: %+v", r.Items)
	}
	text := attentionText(r)
	for _, want := range []string{"Needs you: 2 critical, 3 warn, 1 info", "!! pc: a blue screen 1 time(s) in 24 h", "!! pc: a new administrator", "node 18.0.0 is past its end of life", "could not check: changes (no answer within 4 minutes)"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
}

func TestAttentionOnWindowsSaysNothingNeedsYou(t *testing.T) {
	r := gatherAttention([]attentionSource{{"health", []string{"health"}, func([]byte) ([]AttentionItem, string, error) { return nil, "ok", nil }}}, time.Now())
	if r.Status != "ok" || !strings.HasPrefix(attentionText(r), "Nothing needs you.") {
		t.Fatalf("%+v\n%s", r, attentionText(r))
	}
}

// A broken change log is critical: what it records can no longer be trusted.
func TestAttentionRaisesABrokenChangeLog(t *testing.T) {
	var source attentionSource
	for _, s := range attentionSources("pc") {
		if s.name == "changes" {
			source = s
		}
	}
	items, _, err := source.collect([]byte(`{"devices":[{"device":"pc","status":"broken","detail":"the record before lm-audit-1 was changed or removed"}]}`))
	if err != nil || len(items) != 1 || items[0].Severity != "critical" {
		t.Fatalf("%v %+v", err, items)
	}
}
