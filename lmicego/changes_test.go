package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
)

// A log lmice wrote reads back newest first, its chain whole; a record
// edited afterwards shows as a broken chain.
func TestChangesReadsThisMachinesLogAndChecksItsChain(t *testing.T) {
	log := filepath.Join(t.TempDir(), "events.jsonl")
	at := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for i, action := range []string{"power.set", "tweaks.note", "debloat.apply"} {
		var failure error
		if action == "debloat.apply" {
			failure = errors.New("not an administrator")
		}
		if err := changes.Append(log, action, "lmice "+action, "", "pc", failure, at.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	r, err := readChanges(log, "pc", changesArgs{limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Changes) != 3 || r.Changes[0].Action != "debloat.apply" || r.Changes[0].Outcome != "failure" || r.Changes[2].Action != "power.set" {
		t.Fatalf("%+v", r.Changes)
	}
	if r.Devices[0].Status != "ok" {
		t.Fatalf("%+v", r.Devices)
	}
	text := changesText(r, at.Add(3*time.Hour))
	if !strings.Contains(text, "FAILED lmice debloat.apply") || !strings.Contains(text, "3h ago") {
		t.Fatal(text)
	}
	raw, _ := os.ReadFile(log)
	edited := strings.Replace(string(raw), "lmice tweaks.note", "lmice tweaks.gone", 1)
	if err := os.WriteFile(log, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	r, _ = readChanges(log, "pc", changesArgs{limit: 50})
	if r.Devices[0].Status != "broken" || !strings.Contains(r.Devices[0].Detail, "was changed or removed") {
		t.Fatalf("an edited record: %+v", r.Devices)
	}
}

func TestChangesFiltersAndLimits(t *testing.T) {
	log := filepath.Join(t.TempDir(), "events.jsonl")
	at := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	for i := range 5 {
		if err := changes.Append(log, "tweaks.note", "lmice tweaks note", "", "pc", nil, at.Add(time.Duration(i)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	_ = changes.Append(log, "power.set", "lmice power sleep never", "", "pc", nil, at.Add(5*24*time.Hour))
	now := at.Add(6 * 24 * time.Hour)
	a, err := changesFlags([]string{"--since", "3d", "--search=TWEAKS", "--limit", "1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := readChanges(log, "pc", a)
	if len(r.Changes) != 1 || r.Changes[0].Action != "tweaks.note" || r.Changes[0].At != at.Add(4*24*time.Hour).Unix() {
		t.Fatalf("%+v", r.Changes)
	}
	if !strings.HasPrefix(changesText(r, now), `Changes since 2026-11-23 00:00 UTC, with "TWEAKS":`) {
		t.Fatal(changesText(r, now))
	}
	if since, err := parseSince("2026-11-01", now); err != nil || since != time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).Unix() {
		t.Fatal(since, err)
	}
	for _, bad := range [][]string{{"--since", "yesterday"}, {"--limit", "-1"}, {"--search", ""}, {"--limit"}, {"--other"}} {
		if _, err := changesFlags(bad, now); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

// lmice.exe answers lmice changes itself, from its own log, as JSON too.
func TestChangesRunsOnWindows(t *testing.T) {
	home, _ := asWindows(t, "")
	log := filepath.Join(home, "changes.jsonl")
	if err := changes.Append(log, "power.set", "lmice power sleep never", "", "pc", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"changes", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r ChangesReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.SchemaVersion != changesSchema || len(r.Changes) != 1 {
		t.Fatalf("%v %s", err, out.String())
	}
}

// A log whose first record names one before it had its start cut off.
func TestChangesSaysTheLogsStartWasRemoved(t *testing.T) {
	log := filepath.Join(t.TempDir(), "events.jsonl")
	at := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for i := range 3 {
		if err := changes.Append(log, "power.set", "lmice power", "", "pc", nil, at.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(log)
	_, rest, _ := strings.Cut(string(raw), "\n")
	if err := os.WriteFile(log, []byte(rest), 0o600); err != nil {
		t.Fatal(err)
	}
	r, _ := readChanges(log, "pc", changesArgs{limit: 50})
	if r.Devices[0].Status != "broken" || !strings.Contains(r.Devices[0].Detail, "were removed") {
		t.Fatalf("%+v", r.Devices)
	}
}

// changesFixtureFleet is a fleet whose device pc1 keeps the log fixture
// (testdata/changes, made-up records) as its own and root as lmice-root's
// ("" none): every read runs its script here with sh, on copies.
func changesFixtureFleet(t *testing.T, fixture, root string) *toolsFleet {
	t.Helper()
	home := t.TempDir()
	if fixture != "" {
		raw, err := os.ReadFile(filepath.Join("testdata", "changes", fixture))
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(home, "state", "linuxmice", "audit")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rootLog := filepath.Join(home, "no-root.jsonl")
	if root != "" {
		rootLog, _ = filepath.Abs(filepath.Join("testdata", "changes", root))
	}
	old := toolsRunVar
	t.Cleanup(func() { toolsRunVar = old })
	toolsRunVar = func(_ *toolsFleet, _ string, script string, _ time.Duration) (bool, string, *toolsUnreached) {
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(script, "/var/log/linuxmice/root.jsonl", rootLog))
		cmd.Env = append(os.Environ(), "HOME="+home, "XDG_STATE_HOME="+filepath.Join(home, "state"))
		out, err := cmd.Output()
		return err == nil, string(out), nil
	}
	return &toolsFleet{this: "pc1", loaded: true, machines: []Machine{
		{ID: "pc1", Kind: "device"},
		{ID: "pc2", Kind: "device", Windows: true, SSH: []string{"ssh", "pc2"}},
		{ID: "vps1", Kind: "server", SSH: []string{"ssh", "vps1"}},
	}}
}

// changesAgo is the text's first column, which says how long ago.
var changesAgo = regexp.MustCompile(`(?m)^ *(just now|[0-9]+[mh] ago|[0-9-]+ \([0-9]+d ago\))  `)

// lmice changes answers as the Linux lmice's Rust part did: the goldens
// in testdata/changes are its output for the same logs (the newest 300
// records and one that anchors the chain, lmice-root's log after them, a
// record edited afterwards, a filtered read of the whole log, no log).
func TestChangesAnswersAsTheRustPartDid(t *testing.T) {
	needsPOSIXShell(t)
	for _, c := range []struct {
		golden, fixture, root string
		args                  []string
	}{
		{"plain.txt", "events.jsonl", "root.jsonl", nil},
		{"plain.json", "events.jsonl", "root.jsonl", nil},
		{"limit3.json", "events.jsonl", "root.jsonl", []string{"--limit", "3"}},
		{"filtered.json", "events.jsonl", "root.jsonl", []string{"--since", "2026-11-05", "--search", "FLEET", "--limit", "4"}},
		{"filtered.txt", "events.jsonl", "root.jsonl", []string{"--since", "2026-11-05", "--search", "FLEET", "--limit", "4"}},
		{"nomatch.txt", "events.jsonl", "root.jsonl", []string{"--search", "nothing like it"}},
		{"broken.json", "broken.jsonl", "root.jsonl", []string{"--limit", "2"}},
		{"broken.txt", "broken.jsonl", "root.jsonl", []string{"--limit", "2"}},
		{"empty.txt", "", "", nil},
		{"empty.json", "", "", nil},
	} {
		t.Run(c.golden, func(t *testing.T) {
			fleet := changesFixtureFleet(t, c.fixture, c.root)
			args, err := changesFlags(c.args, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			report, err := fleetChanges(fleet, []string{"pc1"}, args)
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if strings.HasSuffix(c.golden, ".json") {
				if err := cli.WriteJSON(&got, report); err != nil {
					t.Fatal(err)
				}
			} else {
				got.WriteString(changesAgo.ReplaceAllString(changesText(report, time.Now()), "AGO  ") + "\n")
			}
			want, err := os.ReadFile(filepath.Join("testdata", "changes", c.golden))
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != string(want) {
				t.Errorf("got:\n%s\nwant:\n%s", got.String(), want)
			}
		})
	}
}

// -d SERVER is the changes the fleet devices recorded against it (a
// server keeps no log); a name the fleet does not know, and a Windows PC,
// say so in the device's line.
func TestChangesOfAServerAndOfDevicesNotRead(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", "")
	fleet := changesFixtureFleet(t, "events.jsonl", "")
	toolsRunVar = toolsRunScript
	r, err := fleetChanges(fleet, []string{"vps1"}, changesArgs{limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Devices) != 2 || r.Devices[1].Device != "pc2" || r.Devices[1].Status != "not for Windows" {
		t.Fatalf("%+v", r.Devices)
	}
	r, _ = fleetChanges(fleet, []string{"nosuch"}, changesArgs{limit: 50})
	if len(r.Devices) != 1 || r.Devices[0].Status != "offline" || r.Devices[0].Detail != "unknown fleet device: nosuch" {
		t.Fatalf("%+v", r.Devices)
	}
	if !strings.HasSuffix(changesText(r, time.Now()), "nosuch: offline (unknown fleet device: nosuch)") {
		t.Fatal(changesText(r, time.Now()))
	}
	if _, err := fleetChanges(fleet, []string{"pc1", "pc2"}, changesArgs{limit: 50}); err == nil {
		t.Fatal("two devices were taken")
	}
}

// Only the changes made to the server -d names are kept, from every
// device's log.
func TestChangesToAServerAreTheFleetsRecordsOfIt(t *testing.T) {
	fleet := changesFixtureFleet(t, "events.jsonl", "")
	fleet.machines = fleet.machines[:1:1]
	fleet.machines = append(fleet.machines, Machine{ID: "vps1", Kind: "server"})
	r, err := fleetChanges(fleet, []string{"vps1"}, changesArgs{limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Changes) != 53 {
		t.Fatalf("%d changes", len(r.Changes))
	}
	for _, c := range r.Changes {
		if c.Action != "fleet.exec vps1" {
			t.Fatalf("not a change to vps1: %+v", c)
		}
	}
}

// A span longer than the clock goes back to the start, never past it.
func TestChangesSinceHugeSpanIsTheStart(t *testing.T) {
	for _, span := range []string{"200000000000000000m", "9223372036854775807w"} {
		if at, err := parseSince(span, time.Unix(1796000000, 0)); err != nil || at != 0 {
			t.Errorf("%s: %d %v", span, at, err)
		}
	}
}
