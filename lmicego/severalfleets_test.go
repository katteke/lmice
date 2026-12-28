package main

import (
	"bytes"
	"encoding/json"

	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func guiAnswer(t *testing.T, r GuiReport) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Several fleets nobody said are apart are one warning that names them,
// how each is had, and both ways out; a fleet of one, or fleets marked
// apart, are none.
func TestSeveralFleetsAreOneItemUnlessApartOnPurpose(t *testing.T) {
	own := machineFleet{Name: "home", Kind: "own"}
	reached := machineFleet{Name: "work", Kind: "reached", Via: "ctl"}
	member := machineFleet{Name: "home", Kind: "member", Via: "server"}

	items, _, err := severalFleetsItems(guiAnswer(t, GuiReport{Device: "pc", Fleets: []machineFleet{own, reached}}))
	if err != nil || len(items) != 1 {
		t.Fatalf("own and reached: %v %+v", err, items)
	}
	it := items[0]
	if it.Severity != "warn" || it.ID != "fleets:pc:several:home,work" || it.Title != "pc holds 2 fleets: home, work" {
		t.Fatalf("%+v", it)
	}
	for _, want := range []string{"home: this machine's own", "work: reached one way, through ctl", "refused (exit 2)", "lmice mcp"} {
		if !strings.Contains(it.Detail, want) {
			t.Errorf("no %q in the detail %q", want, it.Detail)
		}
	}
	for _, want := range []string{"docs/fleet/company-fleet.md", `[fleets] apart = ["home", "work"]`} {
		if !strings.Contains(it.Fix, want) {
			t.Errorf("no %q in the fix %q", want, it.Fix)
		}
	}

	if items, _, _ := severalFleetsItems(guiAnswer(t, GuiReport{Device: "pc", Fleets: []machineFleet{member, reached}})); len(items) != 1 || !strings.Contains(items[0].Detail, "home: this machine's fleet, through server") {
		t.Fatalf("member and reached: %+v", items)
	}
	// Every fleet but one named apart: on purpose.
	if items, detail, _ := severalFleetsItems(guiAnswer(t, GuiReport{Device: "pc", Fleets: []machineFleet{own, reached}, Apart: []string{"WORK"}})); len(items) != 0 || !strings.Contains(detail, "on purpose") {
		t.Fatalf("apart: %+v %q", items, detail)
	}
	if items, _, _ := severalFleetsItems(guiAnswer(t, GuiReport{Device: "pc", Fleets: []machineFleet{own}})); len(items) != 0 {
		t.Fatalf("one fleet: %+v", items)
	}
	// Three, one named apart: the other two still raise it, and only they
	// are offered for the line.
	third := machineFleet{Name: "acme", Kind: "reached", Via: "acme-ctl"}
	items, _, _ = severalFleetsItems(guiAnswer(t, GuiReport{Device: "pc", Fleets: []machineFleet{own, reached, third}, Apart: []string{"acme"}}))
	if len(items) != 1 || !strings.Contains(items[0].Fix, `apart = ["home", "work"]`) {
		t.Fatalf("three: %+v", items)
	}
}

// lmice gui -o json, which Attention reads, names the fleets lmice.toml's
// [fleets] apart (or fleets.toml) marks, on a machine of several fleets
// without a fleet word.
func TestGuiSaysWhichFleetsAreApart(t *testing.T) {
	c := newCompanies(t, "own", "acmefleet")
	read := func() GuiReport {
		t.Helper()
		var out bytes.Buffer
		if err := run([]string{"gui", "-o", "json"}, &out); err != nil {
			t.Fatal(err)
		}
		var r GuiReport
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err, out.String())
		}
		return r
	}
	r := read()
	if len(r.Fleets) != 2 || len(r.Apart) != 0 {
		t.Fatalf("%+v", r)
	}
	if items, _, _ := severalFleetsItems(guiAnswer(t, r)); len(items) != 1 {
		t.Fatalf("no item for two fleets: %+v", items)
	}
	settings := filepath.Join(c.home, ".config", "linuxmice")
	if err := os.WriteFile(filepath.Join(settings, "fleets.toml"), []byte("apart = [\"acmefleet\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r = read(); !slices.Equal(r.Apart, []string{"acmefleet"}) {
		t.Fatalf("fleets.toml: %+v", r.Apart)
	}
	if items, _, _ := severalFleetsItems(guiAnswer(t, r)); len(items) != 0 {
		t.Fatalf("an item for fleets apart on purpose: %+v", items)
	}
	// lmice.toml's [fleets] wins over the file it replaces.
	if err := os.WriteFile(filepath.Join(settings, "lmice.toml"), []byte("[fleets]\n# a consultant's two clients\napart = [\"workfleet\", \"acmefleet\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r = read(); !slices.Equal(r.Apart, []string{"workfleet", "acmefleet"}) {
		t.Fatalf("lmice.toml: %+v", r.Apart)
	}
}
