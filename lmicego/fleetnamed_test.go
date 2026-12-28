package main

import (
	"strings"
	"testing"
)

func TestTheFleetWordGoesInEveryCommandPrinted(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"lmice vault show work/other", "lmice workfleet vault show work/other"},
		{"run lmice vault protect work, then `lmice attention`.", "run lmice workfleet vault protect work, then `lmice workfleet attention`."},
		{"lmice health; lmice vault show x --in acmefleet", "lmice workfleet health; lmice vault show x --in acmefleet"},
		{"update this one with: lmice tools update lmice\n", "update this one with: lmice workfleet tools update lmice\n"},
		{`{"fix":"lmice tweaks note NAME -y"}`, `{"fix":"lmice workfleet tweaks note NAME -y"}`},
		// Named already, no command, or no command line at all.
		{"lmice workfleet vault show x", "lmice workfleet vault show x"},
		{"lmice acmefleet health", "lmice acmefleet health"},
		{"lmice vault show x --in=acmefleet", "lmice vault show x --in=acmefleet"},
		{"lmice FLEET attention", "lmice FLEET attention"},
		{"lmice: a label, lmice guard: another", "lmice: a label, lmice guard: another"},
		{"lmice-go vault, lmice.exe tools, ~/linuxmice/lmice tools", "lmice-go vault, lmice.exe tools, ~/linuxmice/lmice tools"},
		{"lmice nosuchword here", "lmice nosuchword here"},
		{"lmice Vault", "lmice Vault"},
	} {
		if got := nameFleetIn(c.in, "workfleet"); got != c.want {
			t.Errorf("nameFleetIn(%q) = %q, want %q", c.in, got, c.want)
		}
		if got := nameFleetIn(c.in, ""); got != c.in {
			t.Errorf("one fleet: nameFleetIn(%q) = %q, want it unchanged", c.in, got)
		}
	}
}

func TestColourOnlyWhereTheConsoleTakesIt(t *testing.T) {
	for _, c := range []struct {
		noColour, plain string
		term, ansi      bool
		want            bool
	}{
		{"", "", true, true, true},
		// An old Windows console that refused escape sequences.
		{"", "", true, false, false},
		// Not a terminal: a pipe, a file, Task Scheduler.
		{"", "", false, false, false},
		{"", "", false, true, false},
		{"1", "", true, true, false},
		{"", "1", true, true, false},
	} {
		if got := colourWanted(c.noColour, c.plain, c.term, c.ansi); got != c.want {
			t.Errorf("colourWanted(%q, %q, %v, %v) = %v, want %v", c.noColour, c.plain, c.term, c.ansi, got, c.want)
		}
	}
	// A stream that is no terminal gets the tag plain.
	old := chosenFleet
	t.Cleanup(func() { chosenFleet = old })
	chosenFleet = &machineFleet{Name: "workfleet", Color: "#2563eb"}
	if got := fleetTag(nil); got != "[workfleet] " {
		t.Errorf("fleetTag(no terminal) = %q", got)
	}
}

func TestTheWriterReadsACommandSplitOverWrites(t *testing.T) {
	old, oldOut := fleetWordOut, fleetNamedOut
	t.Cleanup(func() { fleetWordOut, fleetNamedOut = old, oldOut })
	fleetWordOut, fleetNamedOut = "workfleet", true
	var out strings.Builder
	w := &fleetNamedWriter{w: &out}
	for _, part := range []string{"fix: lmice", " va", "ult show x\nask: ", "lmice", " health"} {
		if n, err := w.Write([]byte(part)); err != nil || n != len(part) {
			t.Fatalf("Write(%q) = %d, %v", part, n, err)
		}
	}
	if err := w.flush(); err != nil {
		t.Fatal(err)
	}
	if want := "fix: lmice workfleet vault show x\nask: lmice workfleet health"; out.String() != want {
		t.Errorf("written %q, want %q", out.String(), want)
	}
	// A prompt that does not end in a command is written at once.
	out.Reset()
	w.Write([]byte("Approve? [y/N] "))
	if out.String() != "Approve? [y/N] " {
		t.Errorf("a prompt was held back: %q", out.String())
	}
	// Output that is not lmice's own words passes as it is.
	fleetNamedOut = false
	out.Reset()
	w.Write([]byte("lmice vault show x"))
	if out.String() != "lmice vault show x" {
		t.Errorf("raw output rewritten: %q", out.String())
	}
}

func TestCommandsPrintedNameTheChosenFleet(t *testing.T) {
	newCompanies(t, "own", "acmefleet")
	var out strings.Builder
	if err := run([]string{"workfleet", "commands"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "lmice workfleet describe") || strings.Contains(out.String(), "lmice describe") {
		t.Errorf("two fleets: the commands do not name the fleet:\n%.400s", out.String())
	}
	if fleetNamed("not done: lmice vault protect work") != "not done: lmice workfleet vault protect work" {
		t.Errorf("an error's command is not named: %q", fleetNamed("lmice vault protect work"))
	}
	// --in names it the same way.
	out.Reset()
	if err := run([]string{"commands", "--in", "workfleet"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "lmice workfleet describe") {
		t.Errorf("--in: the commands do not name the fleet:\n%.400s", out.String())
	}
}

func TestOneFleetPrintsCommandsAsTheyWere(t *testing.T) {
	newCompanies(t, "own")
	for _, args := range [][]string{{"commands"}, {"workfleet", "commands"}} {
		var out strings.Builder
		if err := run(args, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "lmice describe") || strings.Contains(out.String(), "lmice workfleet describe") {
			t.Errorf("%v on one fleet changed the commands:\n%.400s", args, out.String())
		}
		if fleetNamed("lmice vault show x") != "lmice vault show x" {
			t.Errorf("%v: one fleet named an error's command", args)
		}
	}
}
